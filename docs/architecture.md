# Architecture: the three-layer block cache

| Field | Value |
|---|---|
| Status | Shipped-behavior reference; kept current against `src/` |
| Date | 2026-09-13 (re-verified against `src/`) |

Shipped in `modelfs` (Zig, libfuse3). A process on a spark only opens `/models/...`.

![Read path: local NVMe, then a cluster peer, then the NFS origin](figures/read-path.png)

Source: [read-path.drawio](figures/read-path.drawio). One piece, one source. Misses block the read until that hole is filled. `/have` bitmaps are cached 2 s per peer and path; on a miss the daemon walks peers, picks a path by score, and Range-GETs the piece.

If the local cache cannot land the fill (full or broken cache disk), that one read is served
from the origin rather than failing EIO over a healthy origin (`serveHydrated` in
src/fuse_fs.zig); the piece stays unmarked and the next miss retries the cache. Peer `/data`
still answers 500 when this node's cache layer fails, so the fetching peer tries
its next path. There is no full-file background stripe: it OOMed UMA.

Setup and the CLI are in the [top-level README](../README.md). This document is what the
daemon does once it is running.

---

## Layout (this cluster)

| Path | What |
|---|---|
| `192.168.0.100:/export/ai` | ZFS NFS export; `.cluster/` holds leases (`<id>.json`) and piece-hash manifests (`manifests/<hex>`, see [Piece integrity](#piece-integrity-blake3-level-1)) |
| `/net/192.168.0.100/models` | NFS origin on sparks, **no `fsc`** |
| `/models` | FUSE (sparks). Empty local dir, uid 1000 |
| `/var/cache/modelfs` | pieces (cache root 0700, tightened at layout; `data/` 0600 files under 0700 dirs, leftover 0755 dirs tightened at layout; `meta/*.pieces` and `pin/` 0600; `status.json` 0600) |
| `:18080` | peer HTTP, bound on all interfaces; non-loopback IPv4 advertised in the lease (127.0.0.1 if none) |

Desktop: mount NFS at `/ai` with `fsc` as in [operations.md](operations.md). Do not run
`modelfs` there.

The origin is the single `tank/ai` dataset, renamed from `tank/models` without
moving files or discarding snapshots. Its NFS export is controlled only by
ZFS `sharenfs`, allowing uid/gid 1000 writes from the desktop and two Sparks
with `sync,root_squash`. Sparks retain their local paths; the desktop uses
`/ai` and its cache environment and Strata settings follow that path. All
clients use `hard` mounts. HF caches and model files are directories within
this same export.

### What the origin must be

Required, and it can be any POSIX directory both nodes see, not only NFS. Two-node with no
shared store is not implemented.

* The mountpoint must not overlap the origin or the cache. FUSE is reentrant: an origin pread
  or a cache write under the mount would nest back through this daemon's own handlers.
* The cache must not overlap the origin, or piece files would land on the shared store and
  nodes would stomp each other.
* Weight files must be regular files. A Hugging Face hub-cache snapshot tree is a symlink farm
  and will not serve; see [operations.md](operations.md).

Every origin open is hostile-tree-safe. The data plane (`originPread` / `originPwrite` in
src/store.zig) uses `O_NOFOLLOW`, so a planted symlink is `ELOOP`, and `O_NONBLOCK`, so a FIFO
at the name cannot hang a FUSE worker. Span fills (`ensureRange` in src/fuse_fs.zig,
`hydrateRange` in src/peer.zig) open once per span via `originOpenRead` and pread per piece
through `originPreadFd` on that fd instead of opening per piece. `sys.chmod`, `sys.statfsNoFollow`, and
`sys.opendirNoFollow` are `O_NOFOLLOW` the same way (`opendirNoFollow` is `O_NONBLOCK` too).
`sys.chmod` falls back to `/proc/self/fd` on every libc spelling of a missing
`AT_EMPTY_PATH` fchmodat (`EOPNOTSUPP` from musl, `ENOSYS`/`EINVAL` from glibc
and older kernels; `chmodFallbackErrno` in `src/sys.zig`), so FUSE chmod works
pre-6.6 on both libcs instead of failing with EOPNOTSUPP on musl.
`preadAll` / `pwriteAll` / `writeAll` / `readOnce` in src/sys.zig return `-errno` from the raw
syscall, the same contract `renameAt2` has, so an origin I/O failure surfaces as the real errno
(EIO, ESTALE) rather than EPERM and an `EINTR` cannot be reclassified by a libc call that lands
between the failure and the check. `sendfileAll` stays on libc `sendfile`: the kernel writes the
file offset back through the pointer it is passed.

---

## Modules

Daemon code lives in a flat `src/*.zig`. Dependencies point downward; there are no cycles.
New code goes in the module that already owns that concern.

| File | Role |
|---|---|
| `c.h`, `c.zig` | Sole door to libfuse3 and libc |
| `sys.zig` | Syscall wrappers: EINTR retry, CLOEXEC, nofollow/owner-only writes, process liveness (`pidAlive`); IPv4 `bind`/`accept`/`connectIn`/`listen`/`getsockname` and socket options through `std.c`; shared IPv4 text (`parseV4`, `isDialableHost`, and `dottedQuad`, which takes network-order `s_addr` and returns a slice of the caller's buffer or null when too small) |
| `piece.zig` | Piece arithmetic (`count`/`cover`/`trackedEnd`), the persisted bitfield codec, and piece-hash manifest overlap (`manifestOverlapPrepared`) |
| `proto.zig` | Peer HTTP and lease wire helpers (`HaveBits`, Range, bearer, lease JSON, `containsControl`), the origin-relative path gates (`relOk`, `relIsCluster`), the origin's cluster path namespace (`cluster_dir`, `manifests_dir`), and the shared `HOST[:PORT]` split (`parseHostPort`) that `--seed`, `--advertise`, and `buildSeeds` all consume |
| `cull.zig` | Free-space watermark policy |
| `fuzzcorpus.zig` | Shared framing for `std.testing.fuzz` seed corpora |
| `store.zig` | Local piece cache, cache-root artifact names (`cacheMetaPath`, `sidecarPieceSize`, `manifestPath`) |
| `discover.zig` | Cluster leases (`walkLeases`, Catalog), `/have` probe cache, path scoring |
| `peer.zig` | Peer HTTP server and fetch client |
| `fuse_fs.zig` | FUSE handlers, daemon `State` (`init`/`spawnWorkers`/`deinit`/`run`/`attach`), discovery/cull loops, process-image handover |
| `handover.zig` | Sealed-memfd knobs+PSK codec and `update` request/ack for `modelfs update` |
| `httpfetch.zig` | Timed HTTP fetch (`fetchWithTimeout`) shared by `hf` and `update`; imports no project module |
| `hf.zig` | Hugging Face pulls: id and ref validation, listing/download endpoints, and the download loop for `modelfs pull` |
| `clispec.zig` | CLI output-mode and `modelfs schema` clispec 0.4 document (no config, token, or network) |
| `update.zig` | Self-update from GitHub Releases: release check, asset selection, SHA256SUMS verification, and binary replacement |
| `main.zig` | CLI and mount wiring into `State.init` / `State.deinit`; mount-time `disableCoreDumps` / `scrubPskEnv` |
| `determinism.zig` | Test-only source guards: the wall clock and sleep are read only through `sys.zig`, and entropy only through `io.randomSecure` |
| `elf_check.zig` | Build-time ELF hardening verifier invoked by `checkHardenedElf` in `build.zig` (PIE, full RELRO, BIND_NOW, RW stack, no RPATH/RUNPATH) |
| `root.zig` | Test aggregator for `zig build test` |

`main` → `fuse_fs` → `peer` → `store` → (`piece`, `proto`, `cull`, `sys`) → `c`, with `discover`
a sibling of `store`: both name the origin's `.cluster` namespace through `proto`, so neither
imports the other and the lease sweep reaches the manifest dir by appending `proto`'s leaf
rather than spelling it again. `proto` and `piece` share the last group, not two levels of it:
`proto` reads `piece`'s bitfield codec, and `store` needs both. `handover`, `hf`, and `update` sit beside
`fuse_fs`/`main`: none of the three speaks FUSE, and `hf` and `update` are the two places that reach a host outside
the cluster (HTTPS through `std.http.Client`, CLI only, timed through the shared `fetchWithTimeout` in `src/httpfetch.zig`).

Time and entropy are the two nondeterminism doors, and both are parameters rather than
globals. `sys.zig` holds the clock (`nowSec` for cross-host lease instants, `monoSec` /
`monoMs` / `monoNs` for elapsed time, `bootSec` for the suspend-spanning stamps, `sleepMs`
for waits); each samples `std.Io.Clock` through the injected `std.Io`, and the background
loops in `fuse_fs.zig` take one sample per round so a round's decisions are a function of
one instant rather than of four reads drifting across it. The handover token is the one
security-sensitive random value and is read through `io.randomSecure`, so a test can seed it
and production keeps the kernel CSPRNG. `determinism.zig` fails the build if either door
gains a second, uninjected entrance.

`@cImport` was removed in Zig 0.17, so C declarations are translated once from `src/c.h` by
`build.zig` (musl targets translate `src/c_musl.h`, which includes `c.h` after working around
translate-c's musl timespec demotion, with `src/c-musl-shim/` first on the include path);
`c.zig` re-exports that module and every other module goes through it. The vendored libfuse3
for `-Dfuse-static` builds carries `-D_FORTIFY_SOURCE=2` in `fuse_static_cflags`, giving the
static single-file binaries fortify buffer-overflow checks in `-Doptimize=fast`. `assert_static_elf`
(`scripts/lib.sh`) holds the static binaries to the same bar `checkHardenedElf`
(`src/elf_check.zig`) runs on the install step: ET_DYN static-PIE (`DF_1_PIE`), `PT_GNU_RELRO`,
eager binding (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`), no `DT_NEEDED`, and a `PT_GNU_STACK`
that is present and non-executable. Stripped release builds (`strip` outside `.debug` in
`build.zig`) carry no DWARF, so no build path leaks into a shipped byte through debug info;
Zig invokes the vendored C sources relatively, so even unstripped objects name only
`./.deps/...` paths. `-Dsanitize-c` (`std.zig.SanitizeC`, off by default) wires Zig's
undefined-behavior sanitizer into the executable and test modules for the gate's final
`zig build test -Doptimize=safe -Dsanitize-c=full` leg in `scripts/check.sh`.
The shipped musl test recipe (`-Dtarget`, `-Doptimize=fast`, `-Dfuse-static`) is single-sourced
in `static_test_flags` (`scripts/lib.sh`), consumed by `scripts/ci.sh`, the static-linux CI
job, `release.yml`, and CONTRIBUTING's manual recipe, and pinned by
`scripts/test_static_recipe.sh`. The host build's system `libfuse3-dev` pin
(`FUSE_DEV_VERSION` in `scripts/install_libfuse3_dev.sh`, with `Acquire::SnapshotDate` pinning
the apt archive itself) must name the same build as the vendored arm64 `.deb`s;
`scripts/check.sh` gates that parity. The VM-cluster harness
(`run_vm_cluster_e2e.sh`) pins its guests' cloud-init packages the same way:
explicit noble versions in `make_vm` against the same snapshot date
(`Acquire::SnapshotDate` written by `write_files` in the cloud-config, so
it lands before the package phase on every guest), so a guest
build never compiles against whatever the live archive serves that day.

One libfuse struct is still reached by hand: `fuse_file_info` carries bitfields, so
translate-c renders it opaque and `fuse_fs.zig` reads its head by offset (`flags` at 0, the
bitfield word at 4, `fh` at 16). That layout, and the explicit `.little` every accessor uses,
is an LP64 little-endian property; a `comptime` guard beside the offsets refuses any other
target the way `c_musl.h` refuses one whose `struct timespec` it cannot reproduce. The
statfs-to-statvfs copy in `mf_statfs` is the mirror-image case: both libcs spell `f_fsid` in
four different types, and the same 8 bytes move either way on LP64. Every word field in
that copy, and the cache block size in `validateCachePieceSize`, goes through `sys.fsCount`,
which reinterprets the bits: glibc types `f_bsize`/`f_blocks` and friends as signed
`__fsword_t`/`__fsblkcnt_t`, so an `@intCast` of a count past 2^63 panics in safe builds
while the bit reinterpretation stays correct on both libcs. `build.zig` refuses any target
that is not x86_64/aarch64 LP64 little-endian (checked with the target's own
pointer width, so an x32 ABI cross build from a 64-bit host is refused too),
and `sys.requireKernelFloor` probes `uname`
at mount and handover startup against the documented 3.17 floor.

The commands that skip FUSE (`status`, `peers`, `pin`, `pins`, `unpin`, `verify`, `dupes`, `pull`,
`update`, `schema`) import `store` and `discover` directly. `schema` is the exception: it
prints the clispec 0.4 document and reads no store, config, or token. `-o` / `--output`
selects `auto` (text on a terminal, JSON otherwise), `text`, or `json`, before or after
the command, including after `help`/`version`, which `classifyMeta` in `src/main.zig`
consumes and value-checks before answering instead of dying as a positional error. The
`config` command's schema entry lists the mount options without the mountpoint `dir`
positional, which `config` itself refuses. Usage refusals (`diagUsage` in `src/main.zig`: a missing value, a bad
`--piece`/`--listen`/`--seed`/`--advertise`/`--log`/`--id`, watermarks, an unknown
`MODELFS_*`, a flag on the wrong command, a bad `update --repo`, `mount` without `--origin`) exit 2; in JSON
mode that line is the last stderr object (`kind` `usage`). Failures on the scriptable
commands (`peers`, `pin`, `unpin`, `verify`, `dupes`, `pull`, and `mount` startup before the
daemon serves) go through `diagFailed` too, so the JSON error object is the last stderr
line there as well; `pull` uses `diagFailedHint` so its actionable refusal rides in the
object's `hint` field (text mode folds it into the one line), and `hf.pull` logs no
HTTP-status failure of its own. `update --check` together with `--reload` is a usage
refusal (exit 2). The schema declares `--psk` on every command that accepts it
(`parseArgs` accepts it unconditionally; only `mount` reads the secret). Daemon
steady-state lines stay on the journal logger. A non-regular
`verify` target and a missing `dupes` manifest exit 1 (`diagFailed`, kind `failed`).
`verify`, `config`, `update`, `mount`, `version`, and `schema` keep their
text (or, for `schema`, the JSON document) whichever way `-o` is set. They admit paths through `relOk`/`relIsCluster`
and name cache and origin artifacts through Store (`cacheMetaPath`, `sidecarPieceSize`,
`manifestPath`, `manifestsDirPath`) rather than reconstructing those joins. Status and update
locate the heartbeat through `Store.cacheStatusPath`, which takes a cache root without
requiring an initialized Store. Pin, verify, and
dupes pass the process `std.Io` into Store so recency and retry instants stay on the injected
clock. `dupes` compares manifests through `piece.manifestOverlapPrepared`; `update` is a thin
client of `status.json` liveness and `pull` of `hf.pull`.

---

## Metadata and namespace operations

`stat`, `readdir`, `mkdir`, `rmdir`, `chmod`, `statfs`, `unlink`, `rename`, and `fsync` go
straight to the origin. `open`, `write`, `create`, and `truncate` go to the origin first, then
to this node's cache.

### Retries after a lost reply

FUSE can replay an operation whose reply was lost, so the destructive ones are idempotent:

| Operation | Already done | Wrong type at the name |
|---|---|---|
| `mkdir` (`Store.mkdirOrigin`) | success | `EEXIST` on a non-directory |
| `rmdir` (`Store.rmdirOrigin`) | success | `ENOTDIR` on a non-directory, `ENOTEMPTY` if not empty |
| `unlink` (`Store.unlinkOrigin`) | success | `EISDIR` on a directory |

`rmdir` of the mount root (empty rel) is `EBUSY`.

`unlink` and `rename` (`Store.renameOrigin`) also drop cache identity through `Store.forget`,
including when the origin name is already gone, so a replayed request cannot leave a sidecar
that a same-size recreate would then serve as the new file. A replayed rename whose source is
gone converges to success only when the destination exists and the call did not ask
`RENAME_NOREPLACE`: with that flag a destination that exists is the collision being refused, and
reporting success would claim a move that never happened. A replayed `RENAME_EXCHANGE`
(`Store.renameOrigin`) would swap the pair back and undo a completed exchange, so a bounded
16-slot ring records each completed exchange's post-swap `OriginId` pair plus both purge
epochs; a retry naming that pair converges without touching the origin, while any intervening
forget, write, or replacement moves an identity or epoch and the exchange runs for real.
Unlinking a file another process
still has open removes it: there is no `.fuse_hiddenNNNN` rename, which on a shared origin
would be visible to every other node and orphaned if this one died.

### Cache identity

Marks are only trusted while they provably describe the object currently at the path.

* `create` (`O_TRUNC`, or `O_EXCL` which fails EEXIST and leaves the origin untouched) and
  `truncate` with no live cache entry drop persisted marks through
  `Store.distrust`, for the same replay reason.
* A create replay against the entry its first create warmed converges the same
  way: `Store.warmupCreated` records that entry's origin identity and generations
  as the applied create, and `mf_create`'s replay check (`Store.createReplayApplied`)
  answers success without the second detach-and-distrust when the opened fd still
  names the identical empty file with generations untouched. Bytes written in
  between move the identity or a generation, so a distinct create still truncates
  and distrusts as before. (On a filesystem whose stamps an empty-file truncate
  does not move, the check can also answer for a distinct same-tick create; the
  entry it keeps is size 0 with no marks, and the open already truncated the
  origin, so the state still matches one create.)
* A truncate replay against a live entry converges in `Store.applyTruncate`: the
  entry records the origin identity, size, and generations (`writes`,
  `write_seq`, `bits_gen`) of the wipe it applied, and a second call naming the
  identical identity at the identical size with those generations untouched is
  a no-op success instead of a second wipe. Any intervening write, refill, or
  reconcile moves a generation and the next truncate wipes as before.
* A cold `Store.get` whose sidecar geometry does not match the origin size persists that wipe,
  so a restart cannot reload the old marks.
* A same-size rewrite is the same wipe (`Store.getIdentified` / `OriginId`), detected by a newer
  origin mtime, a different inode, or a moved origin ctime. Size-only reconciliation used to keep the previous
  object's pieces. An older stamp on the same inode is NFS attribute lag, not a rewrite, only when both
  stamps are older or equal and at least one is strictly older (`strictlyOlderSameIno`); an older
  mtime beside a newer ctime is a preserved-mtime rewrite (`cp -a`, `rsync -t`, an NFS restore): utimensat
  can set mtime back but never ctime, so the ctime stamp catches what mtime ordering cannot.
* That identity rides as an optional trailer on `meta/*.pieces` and on published piece-hash manifests,
  so a restart still sees it. Writers emit the v2 (40-byte, mtime+ino+ctime) trailer; readers accept the
  24-byte v1 form (mtime+ino, the pre-ctime rules) and no trailer, so a mixed-version fleet degrades to
  the v1 checks instead of refusing each other's artifacts. Downgrade is not symmetric: a pre-v2 binary
  accepts only the bare body and the 24-byte trailer, so it reads a v2 sidecar as corrupt (`BadBitfield` in
  `Bitfield.decode`, cache treated as empty and refilled) and a v2 manifest as corrupt (`BadManifest` in
  `manifestDecode`, peer fills unverified). A rollback across v2 artifacts must discard the local
  `meta/*.pieces` sidecars and the published `.cluster/manifests/` entries first.

### Reads

`read` (`fileForRead` in src/fuse_fs.zig) uses a live cache entry without restatting the
origin: `open` and `getattr` already sampled it, and a getattr on every FUSE read would
make the warm NVMe path pay NFS. Size changes through the mount update the entry in place, and
an external origin rewrite becomes visible on the next open (NFS close-to-open). A cold read,
with no live entry, still stats the origin.

The reply buffer comes from a fixed pool (`claimReadBuf`), not the allocator: the kernel asks
for at most `max_pages * PAGE_SIZE`, which libfuse caps at 1 MiB, so a slot that size never
forces a short reply. There are `read_slots` (16, the same bound `peer.Server.max_inflight`
uses), filled on first use so an idle mount holds none and a single reader holds one. A burst
past the last slot falls back to the allocator rather than blocking a reader.

### Hidden and refused names

`.cluster` is the cluster control plane and is not part of the filesystem the mount presents.
It is hidden from FUSE `readdir`, answers `ENOENT` on lookup and `EPERM` on mutation, answers
404 on peer `/have`/`/data`, and is refused by `modelfs pin`/`unpin`/`verify`/`dupes`
(`relIsCluster` in src/proto.zig).

Names that fail `relOk` (C0/DEL, UTF-8 C1, Default_Ignorable, and the remaining
invisible Cf signs in `containsControl` src/proto.zig) are omitted from FUSE `readdir`
the same way open and getattr refuse them. NFC/NFD spellings and non-UTF-8 names still list:
identity is byte-exact. Incoming lease JSON whose `id` fails `validId` is ignored at
`Catalog.refresh`, so a planted `"id":"spark1\u200b"` is not a peer; `modelfs peers`
applies the same `validId` and dialable-address gates when copying rows, so the listing
never shows a lease the daemon would not dial.

---

## Discovery

Node identity is the hostname, not an IP. IDs are limited to 246 bytes so the atomic
`<id>.json.tmp` staging name fits Linux's 255-byte filename limit. `hostname` in
src/discover.zig reads into scratch sized for the longest name either libc allows
(glibc `HOST_NAME_MAX` 64, musl 255) and any valid id, and falls back to `node` loudly
on a truncated read instead of publishing a shared prefix another node's longer
kernel hostname could collide with. Each spark writes a lease
on the **origin** (not through FUSE):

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

Refresh every 10 s, `until` = now + 30 s in Unix epoch seconds. A lease expires at
`now >= until + 15 s`, both in discovery and `modelfs peers` (`leaseLive` in src/discover.zig).
The 15 s margin covers cross-machine clock skew: `until` is stamped from the publisher's
`CLOCK_REALTIME` and compared against the reader's, so an NTP step, a VM restored from a
snapshot, or a drifted RTC would otherwise evict a live peer (publisher ahead) or pin a dead
one (publisher behind). A dead node still disappears at one TTL plus the margin. Expired leases are dropped and a node
skips its own `id`. No PSK in the JSON. A failed write or rename of `<id>.json.tmp` unlinks the staging file
in `Catalog.publish`, so a retrying tick cannot keep it alive by refreshing its mtime.

Every node also sweeps the directory each tick, unlinking lease files older than 300 s and
abandoned `<id>.json.tmp` files from crashed publishes, never its own lease. Age is measured
against **this node's own lease mtime on the origin** (the NAS clock), compared as a full
`(sec, nsec)` instant (`sweepCutoff`/`sweepDir` in src/discover.zig): comparing NAS mtimes to
the spark's `CLOCK_REALTIME` would unlink live peers whenever the NAS ran minutes behind.
If the own lease cannot be statted, cleanup skips the tick rather than using the node's clock.
Stale names are collected and then unlinked in filename order (`sweepLeases` in
src/discover.zig), so NFS readdir order cannot decide which claim disappears first if the
sweeper crashes mid-tick.

The origin root must be writable by uid 1000 so `.cluster` can be created.

The advertised address list is every non-loopback IPv4 except 169.254, `0.0.0.0`, and
`255.255.255.255`, sorted by ip then port (`addrTieLess` in src/discover.zig, `leaseAddrs` in
src/discover.zig) so `getifaddrs` order and `--advertise` flag order cannot change the document.

---

## Path score

A path is `(peer id, ip, port)`.

```
score = ewma_goodput_bps / (1 + hops) / (1 + inflight)
```

- **goodput**: EWMA of Range replies (bytes / monotonic elapsed time), in B/s, so an NTP step
  cannot move a score. The prior until the first measured transfer (a successful piece fetch,
  not a `/have` probe) is 100 MB/s; a lease `mbps` (Mbit/s) is converted to B/s instead when
  nonzero. `rangeBps` returns 0 for a non-positive or non-finite rate, or above 1 TB/s (a 1 ns
  clock tick on an 8 MiB piece is ~8.4e15 B/s), and `Catalog.updateGoodput` drops any
  non-positive or non-finite sample, so neither can pull the EWMA toward 0 B/s or toward an
  infinitely fast path. `pathScore` itself floors a non-finite EWMA to the 1 B/s floor, so a
  `+inf` score cannot win `pickBest` outright. The EWMA writers (`updateGoodput`, `finishFetch`)
  reset a non-finite prior to the new sample instead of blending it (NaN fails `<= 1`, +inf
  passes `> 1`, so either would otherwise poison the path permanently).
- **hops**: 0 if the same IPv4 /24 as a local address, else 1.
- **inflight**: pieces already assigned to that path.

### Choosing a source

On a miss, one `/have` walk per peer (`probeCandidates` in src/peer.zig). Addresses of the same
`peer id` are tried best-first until one answers, so a multi-homed node costs one round trip
and a dead preferred NIC falls through to that node's remaining interfaces rather than hiding
the whole node.

Among paths whose bit is set, fetch from the max-score address (`pickBest`). Ties break by ip
bytes then port (`candTieLess`, delegating to `addrTieLess`), never by lease-file or `getifaddrs` order: cold clusters start
every path at the same prior, so an unspecified tie would let environment enumeration pick the
winner. `Catalog.refresh` sorts the live path list by (peer id, ip, port) and
`groupPathsByPeerId` sorts the outer probe-group list by peer id, so lease-directory readdir
cannot decide snapshot or probe-todo order either.

A failed `/data` falls to the next
path, then NFS. Never two sources for one piece. A node that has written the path through the
mount (`Store.wroteLocally`) hydrates further misses of that path from the origin, not from
peers: a peer's cached piece can predate the write, and landing it would hide the writer's own
bytes.

### The probe cache

Probe answers are cached per (path, file) for 2 s (`Catalog.have_ttl_ms`), so a sequential fill
of one large model sends `/have` once per peer per TTL window instead of once per peer per
piece.

The cache holds 32 (file, ip, port) lines (`Catalog.have_cache_cap`). Overflow evicts an
expired line if one exists, else the soonest-to-expire; equal expiry (concurrent probes of one
fill share one clock sample) breaks by (rel, ip, port), so insert order cannot pick the
casualty. A concurrent multi-file fill may still re-probe within the TTL when a live line is
the victim.

Sequential fills consult that line through `Catalog.haveHas` (one bit, no bitmap copy) and,
when every live peer already has a line, `Catalog.collectCachedCands` (no snapshot, no probe
thread); `haveGet` still returns an owned `proto.HaveBits` for callers that need the whole
field.

Hits and healthy 404 misses are both cached, a 404 as an empty bitmap. A stale hit can at worst
route a fetch to a peer that no longer has the piece, which the next-path fallback already
handles; a stale miss delays noticing that peer for one TTL. Connection failures are not cached
as answers, but `Catalog.probeBackoffActive` suppresses re-dials to that peer for the same TTL
(`probeSlots` answers the group "no piece" without dialing when every address is suppressed);
a success clears the mark, and a grid mismatch (`Catalog.noteProbeMismatch`) logs once without
ever suppressing, since that peer answered.

Concurrent fills of the same file (a large FUSE read covering many pieces, or a TTL expiry
under several workers) share one probe walk (`Catalog.probeTryClaim` in src/discover.zig, taken
in `fillFromPeers`): without it each worker would `/have` every peer at once and saturate the
16 inflight slots. Waiters park on `Catalog.probe_cond` (`Catalog.probeWait`) until
`Catalog.probeRelease` wakes them and retry the have cache; the condition is broadcast-only, so
each waiter re-checks its own rel against the remaining deadline on every wake (another rel's
release does not end its wait early); cap overflow probes without
joining, so a many-file cold start cannot stall behind a slot that will never name that rel.

The wait is bounded by `probe_wait_max_ms`: one walk costs up to `dial_timeout_ms` per
address, so a peer that is down or wedged can hold the claim for seconds. Past the bound the
waiter takes the unclaimed probe cap overflow already takes. The work is then done twice,
which beats never being done.

---

## Auth and HTTP

Same secret on every spark: `/etc/modelfs.psk` mode 0600, or `MODELFS_PSK_VALUE` in the
environment. The mount refuses to start without one. A world-readable PSK file is refused at
load and group-readable warns; either source must also be at least `proto.min_psk_bytes` (32)
bytes after trimming (`loadPsk` in src/main.zig) — the peer port answers bearer guesses at
line rate with no lockout, so a one-word secret would be online-brute-forceable, and the
documented `openssl rand -hex 32` secret (64 chars) clears the floor.

On mount the daemon zeros `RLIMIT_CORE` so a crash cannot dump the secret (the mount exits if
that limit cannot be set), overwrites `MODELFS_PSK_VALUE` in the process environment in
place (X-filled value, preserving `MODELFS_PSK_VALUE=`) so the
`auto_unmount` helper cannot inherit it, and wipes the in-memory copy on teardown
(`disableCoreDumps` / `scrubPskEnv` in src/main.zig).

Three routes, all `GET`, all closed after one response (`Connection: close` on both ends).
The heads the daemon sends (`sendRequest` in src/peer.zig), `Range` only on `/data`:

```
GET /ping HTTP/1.1
GET /have?path=<url-encoded rel> HTTP/1.1
GET /data?path=<url-encoded rel> HTTP/1.1
Range: bytes=start-end
Host: <ip>:<port>
Authorization: Bearer <psk>
Connection: close
```

Every request requires the bearer token, including `/ping` and non-GET methods: those answer
401 without a token and 405 with one. The server listens `0.0.0.0` on each unique advertised
port (default 18080). `Host` is required of an HTTP/1.1 request and ignored by the server; the
bearer token is the only credential, so there are no scopes or roles to document.

At most 16 HTTP handlers run at once. A connection arriving while all 16 are busy is closed
immediately without a reply, so saturation shows up on the fetching peer as a failed transfer
(it falls through to its next candidate address, then the origin) rather than as queuing, and a
manual probe sees an empty reply rather than an error status.

Listen sockets, accepted connections, and files are opened close-on-exec (`sys.socket`,
`sys.accept`, `sys.open`) so the `auto_unmount` fusermount helper spawned at mount cannot
inherit them: a helper still holding the listen fd would keep the port bound after
`Server.stop`, and the next start would fail to bind.

### `/have` and the piece grid

`/have` replies carry `X-Piece-Size: <n>`, the piece grid the bitmap's bits are indexed
against. A fetcher running a different `--piece` treats that peer's answer as no-answer instead
of routing fills by bits that cover different byte ranges. A fleet should still run one piece
size: mixed grids degrade to origin traffic, never to wrong data. Peers older than this header
read as unknown and are assumed aligned. An advertised `0` is not unknown: `--piece 0` is
refused at mount, so a zero on the wire fails the probe like any other malformed grid.

The bitmap body is raw bits: one byte per eight pieces, bit i naming piece i least-significant
bit first, `ceil(pieces / 8)` bytes long. A bitmap that would exceed 16 MiB
(`max_have_body_bytes` in src/peer.zig, the same cap fetchers enforce) answers 500 without
opening a cache entry, so a huge sparse origin file cannot drive a half-gigabyte snapshot.
`piece.count` clamps at 2^32-1 pieces (`trackedEnd` in src/piece.zig); bytes past that have no
bit, and FUSE and peer reads take them from the origin rather than treating an empty `cover` as
a cache hit, which a sparse pread of the hole would otherwise answer with zeros.

### Status codes

Framing is identical on every endpoint: `Content-Length` always present, `Connection: close`,
empty body on errors.

| Status | When |
|---|---|
| 200 | `/ping` (`text/plain`, body `ok`) or `/have` (`application/octet-stream` bitmap + `X-Piece-Size`) |
| 206 | `/data` partial content (`Content-Range`, `application/octet-stream`) |
| 400 | Authenticated GET with an empty target, missing or invalid HTTP version, or extra request-line tokens; missing, empty, undecodable, or unsafe (`..`, absolute) `path`, or a `path` too long to name any file under the origin root; a request `Content-Length` that is not unsigned decimal digits (RFC 9110 `1*DIGIT`); missing, malformed, or inverted (`end < start`) `Range` on `/data` |
| 401 | Missing or wrong bearer token (`WWW-Authenticate: Bearer`), including on non-GET |
| 404 | Unknown path, a `.cluster` control path, or the origin has no regular file at `path` |
| 405 | Authenticated request whose method is not GET (`Allow: GET`) |
| 416 | `/data` range start at/after EOF, with `Content-Range: bytes */<size>` naming the complete length (an over-long end clamps to EOF instead) |
| 500 | This node's cache layer failed (entry open, bitfield snapshot, hydration write, serve verify failure), or a `/have` bitmap that would exceed the 16 MiB fetch bound |
| 502 | The origin is unreachable or failed (stat/pread error, or a size that does not fit `off_t`), i.e. retry another peer |

### Wire parsing

`path` is percent-decoded once. Every `%` must be followed by two hex digits;
invalid or incomplete escapes return 400 on both `/have` and `/data`. Encode a
literal `%` as `%25`. A literal `+` stays `+`; encode spaces as `%20`.

A `/data` end past EOF clamps to it, and `bytes=N-` means through EOF (RFC 9110); suffix ranges
(`bytes=-N`) are rejected. The `bytes` unit is case-insensitive in both `Range` and
`Content-Range`; responses use lowercase. Wire integers (`Range`, `Content-Range`, `Content-Length`,
`X-Piece-Size`) are unsigned decimal digits only: a leading sign or interior
underscore is malformed, the same rule RFC 9110 uses for Content-Length. Leading zeros are
accepted, including fields longer than 20 digits when the numeric value fits `u64`;
request and response head limits still apply. Status lines are
`HTTP/1.1` plus a 3-digit code, so `2000` is not 200 and `4040` is not a healthy miss.

The fetching peer requires `206` plus a `Content-Range` whose start matches the request, whose
end is at most the request end (EOF clamp), and whose selected length equals `Content-Length`;
a shorter body under a matching window is refused rather than cached. A numeric complete
length must exceed the inclusive range end; an unknown complete length (`*`) is accepted.
`v0.1.0` servers already
send that header on every 206, so a mixed fleet still fills. Errors carry no body: both peers
of a conversation parse only the status line.

---

## Cache cull

Like cachefilesd, on **percent free** of the filesystem that holds `/var/cache/modelfs` (here
the 3.6T root): unprivileged available blocks (`statfs.f_bavail` via `cull.freePercent`), not
root-reserved `f_bfree`. `freePercentChecked` reads both counters through `sys.fsCount`:
glibc types them as signed `__fsword_t`, and a direct unsigned cast would read a count
past 2^63 as a huge value, so one free block on a filesystem larger than 8 EiB would
report about 100% free and culling would never start.

| flag | default | meaning |
|---|---|---|
| `--brun` | 10 | stop culling |
| `--bcull` | 7 | start culling |
| `--bstop` | 3 | cull harder |

Culling punches piece-sized holes (default 8 MiB, `FALLOC_FL_PUNCH_HOLE`), clears that bit,
and leaves the sparse file. The next read hydrates that piece again.
Mount and handover startup require `--piece` to be a positive multiple of the
cache `data/` filesystem's `statfs.f_bsize` (`validateCachePieceSize` in src/main.zig).
Partial-block punches zero bytes without freeing their blocks; this check prevents
sub-block or unaligned piece grids from making culling ineffective, including on
64-KiB-block aarch64 filesystems.

Live entries are LRU by last access: FUSE reads, fills, and peer `/data` transfers
stamp `last_access`. The cull skips `pin`, files accessed in the last 10 s, pieces this node is
still filling, and entries with a cache-fd transfer in flight (`Cached.xfer`: peer
`/data` and the FUSE read from the bit sample through pread). Punching mid-send would
ship hole zeros the fetching peer cannot tell from real data.

Each round samples the 32 oldest idle live entries (`considerIdle` in src/store.zig) instead of
allocating and pinning the whole map to punch one piece; equal-recency ties break by rel bytes.
A cache data path that does not fit `PATH_MAX` (or a failed `disk_ops` claim in
`punchDiskBatch`) warns once per round that bytes stay cached instead of reading as
"nothing punchable" while `cullLoop` still reports a culling phase.
When the live sample has nothing punchable, `cullDiskBatch` samples cache `data/` by
ctime (including after a restart, when nothing is in memory yet) and punches orphans; pins are still
skipped, but that path has no 10 s recency window. Unclaimed data files with no matching
sidecar are punched as a whole KEEP_SIZE extent.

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

`cull.phase` in src/cull.zig starts culling at or below `--bcull` and stops at or above
`--brun`; between them it keeps the previous phase. `cullLoop` in src/fuse_fs.zig calls
`Store.cullBatch`, which punches up to 16 pieces per round in batched durable sidecar `fsync`s
(`Store.punchPieces`/`Store.punchDiskBatch`, coalescing contiguous runs into single
`fallocate(PUNCH_HOLE)` calls), stopping early when nothing can be culled. At or
below `--bstop`, the wait between rounds drops from 1 s to 500 ms.

`pin` is a marker under `pin/`. `pins` (`Store.listPins` in `src/store.zig`, `cmdPins` in
`src/main.zig`) lists every marker sorted — one relpath per line, one JSON object per pin —
the capture a cache-loss rebuild replays through `pin` (`docs/recovery.md` section A). It is
origin-free and creates no layout, so the capture runs before and after a wipe. Culling itself never unlinks: after every piece is punched,
`reapIdle` (every 30 s, 300 s idle) closes the fd of an idle unpinned entry and unlinks the
artifacts of entries that are still fully empty. That bounds per-path bookkeeping, not the map
itself: an entry that has cached a piece is never evicted before `Store.forget`, so the files map
still grows with the number of distinct model paths this node has ever read. `Store.forget`
unlinks cache artifacts when the origin name goes away through unlink or rename.

---

## Piece integrity (blake3, Level 1)

Every piece that lands in the cache carries a blake3 digest of its bytes (`piece.digest` in
src/piece.zig, `Store.Cached.hashes` in src/store.zig), recorded at admit.

Verification happens twice:

* **At admit.** A peer fill is only accepted when a trusted digest already exists to check it
  against (`hydratePiece` in src/fuse_fs.zig, `expectedHash` in src/store.zig). Bytes that fail
  are discarded unmarked and the piece refills from the origin (`fill_err_verify`).
* **Before every `/data` serve.** Cached bytes are rehashed
  (`verifyRange` in src/peer.zig). A mismatch drops the transfer with a 500, counts
  `serve_verify_fail`, and **self-heals**: `Store.healPieceIfGen` clears the piece's mark so the next
  fill re-hydrates from the origin instead of failing every serve of that piece.

`modelfs verify <rel>` rehashes a whole file's cached pieces against the manifest and clears
mismatched marks the same way; a marked piece whose cached bytes cannot be read leaves its mark,
is counted in the summary's read-failure suffix rather than the no-trusted-hashes one, and makes
the command exit 1, because the audit did not complete. It takes the piece grid from the cache's own sidecar header rather
than from `--piece`, because the daemon that wrote the marks chose the grid, and holds a recorded
grid to the same rule `--piece` is held to at mount: a positive multiple of the cache filesystem
block size. The header is eight bytes read off disk and everything downstream sizes itself from it
(`piece.count` sizes the bitfield the open allocates, the verify buffer is a `piece_size`
allocation), so a grid the mount path would have refused stops the run instead. Local FUSE reads
are not re-verified per read, so a piece that is corrupt but never served to a peer waits for
`modelfs verify` (operations.md, Integrity runbook).

### Where trusted digests come from

**Origin fills and this node's own write-throughs.** The origin is the write authority, so bytes
read from it, or written to it by this node, are trusted, and their digest becomes the reference
for every later fill of that piece, including refills after a cull.

**The piece-hash manifest** (`Store.publishManifest` in src/store.zig), published on the origin
at `.cluster/manifests/<hex>` where `<hex>` is `blake3(rel)` hex (`piece.manifestName`): a
deterministic flat name, so no nested directories and no traversal risk. Any node that wrote or
filled a file publishes its digests at close (`mf_release` in src/fuse_fs.zig), so an ingested
file gets a manifest from its writer and a legacy file with no manifest gets one from the first
node that fully origin-reads it.

Readers load the manifest lazily, once per entry size (`expectedHash`), merging only hashes this
node does not already hold from an origin fill or write-through. Loading is deliberately
conservative:

* A transient load failure (an NFS negative cache hiding the writer's just-published manifest)
  is retried after `manifest_retry_ms` against the caller's monotonic instant, rather than
  disabling peer fills for the entry's lifetime.
* A manifest whose grid, size, or origin identity (mtime/ino/ctime trailer) disagrees with the
  reader's is ignored: origin fills, no peer verification.
* A load that races a wipe (`writes` bumped by a size change, same-size rewrite, or distrust
  while the origin read is off `file.mu`) is dropped rather than merged.
* A manifest whose mtime predates `Cached.origin_id` is retried the same way
  (`Store.tryLoadManifest`). The blob still names the previous object's digests at the same
  `file_size`, and admitting them would let a peer fill resurrect pre-rewrite bytes.

The load is singleflighted per entry: the retry gate alone does not serialize it, because the
origin read sits off `file.mu` and the gate is re-armed only after that read returns. The entry
carries a load claim sampled under the same lock (`Cached.manifest_loading`, the shape
`beginFill` and `Catalog.probeTryClaim` use for the fill and probe walks), so concurrent
hydrations of one file produce one origin read rather than one per inflight worker. Losers skip
the load, miss the lookup, and hydrate from origin, which is the answer a node with no manifest
already gets. The claim clears on every exit of the load, so a transient failure cannot leave
the entry permanently unverified.

A file with no manifest anywhere has no trust reference, so its fills stay origin-only. That is
the cost of never serving unverified bytes (threat-model.md, former gap R2).

### Digest lifetime

Digests survive a punch (they are the expectation a refill must meet) and are dropped together
with the marks on size change, same-size rewrite (mtime/ino/ctime), distrust, and forget
(`Store.clearHashes`).

The sidecar bitfield prefix is unchanged; an optional origin-identity trailer follows the bits
so a restart can still detect a same-size rewrite. `Bitfield.decode` accepts a blob only when
both the geometry it records and the geometry the caller asks for name one of three lengths: the
body alone, the body plus the 24-byte v1 trailer, or the body plus the 40-byte v2 trailer. A recorded file covering more pieces
than the caller is loading used to pass on its own geometry and have the extra body bytes
dropped, and `Store.loadBits` reads the trailer at the caller's body length, so the dropped
bytes were decoded as the identity and the stale marks survived the rewrite. That length is now
`BadBitfield`, the same answer a trailer torn mid-write gets. A pre-v2 binary refuses the v2 length the same
way, so its `loadBits` treats the sidecar as empty and refills, and its manifest loader treats a v2 manifest
as corrupt and leaves peer fills unverified; only the current reader accepts all three lengths. The same identity is an optional trailer on
the origin manifest, so a rewrite cannot keep the previous object's hashes as the trust
reference for peer fills. Hashes ride in memory and in the manifest, not in the bit bytes.
`OriginId` reads that trailer into an `i64` second, an `i64` nanosecond, and a `u64` inode, plus —
in the v2 form — a second `(second, nanosecond)` pair for `st_ctim`, and
`eql`, `contentChanged`, and `newerThanMtime` order those fields; a fuzz harness drives
the decode, the write/read pair, and the three predicates over raw trailer bytes from
independent operands, so a corrupt stamp cannot reorder a load the codecs accept. A trailer
read floor-carries an out-of-range nanosecond field into the second field on decode
(saturating at the i64 ends): the kernel only writes normalized stamps, and the predicates
order the `(second, nanosecond)` pair lexicographically, so a planted pair like
second 100 plus two seconds of nanoseconds would otherwise alias an instant below the
kernel's next second and let a stale manifest or a same-size rewrite pass as current.

Manifest blobs are bounded (64 MiB, `Store.max_manifest_bytes`), parsed by a fuzzed codec
(`piece.manifestDecode`), and published atomically (tmp + rename, lazy mkdir of
`.cluster/manifests` like lease publish); lease walks skip them (no `.json` names). A crash
between a publish's staging write and its rename leaves `<hex>.tmp.<pid>.<seq>` on shared
storage, and no later publish reuses that name, so the same tick sweep unlinks manifest
staging files past the 300 s age alongside the stale leases. Published manifests are flat hex
with no extension and are never swept.

---

## Writes and races

A write is NFS 1:1, then a copy into this node's cache. If NFS fails, the write fails. There is
no write-back buffer.

```mermaid
sequenceDiagram
    participant K as kernel (FUSE)
    participant W as mf_write
    participant O as NFS origin
    participant C as this node's cache
    K->>W: write(buf, off)
    W->>O: originPwrite
    O-->>W: n bytes landed
    W->>O: statOrigin (size + identity sample)
    alt observed size == write end
        W->>C: cacheFillIdentified (marks preserved, short tail dropped)
    else size diverged (NFS lag or foreign write)
        W->>C: getIdentified (conservative mark reset)
    end
    C->>C: pwrite cache fd, mark fullCover pieces, record digests
    W-->>K: n
``` `originPwrite` (and FUSE create/truncate, lease/status/sidecar
`writeFile*`) treat a failed close after a successful write as failure: NFS reports delayed
write errors there.

`fsync` and `fdatasync` through the mount (`Store.originFsync` in src/store.zig) open the origin
name and issue the matching COMMIT. An unwired FUSE `fsync` would return ENOSYS, which the
kernel converts to success (`no_fsync`), so later fsyncs would never reach the origin.

`create`, `mkdir`, and `chmod` apply the caller's permission bits only (`clientCreateMode` in
src/fuse_fs.zig): setuid, setgid, and sticky are stripped so a mount writer cannot plant a
daemon-owned special-bit executable.

### Keeping marks honest across a write

`Store.copyIntoCache` bumps a per-entry write generation unless the copy already fully covers
marked pieces (a FUSE retry of the same write-through), and records blake3 digests for the fully
covered pieces from the write buffer; boundary pieces drop their old digest, since their bytes
are now a mix.

That generation is what makes concurrent mutation safe. `Store.completeFill` drops an in-flight
fill whose generation no longer matches, and `Store.finishPiece` re-checks it after the cache
write, so a truncate, size reconcile, or distrust that landed during the pwrite cannot mark the
fill's pre-mutation bytes.

If the cache copy itself fails, overlapping piece marks drop and the sidecar is saved, so this
node's reads and `/have` answers cannot serve pre-write bytes; those pieces refill from the
origin. A retry of bytes already in the cache (matching hashes) is a no-op; any other
overlapping range is unmarked so readers refill from the origin.

### Lock ordering against culls and sends

* Size mutation takes one pair, `Store.lockContentAndState` (`content_mu` then `file.mu`), and
  the grow half of it is `Store.growToLocked`. A site that took `file.mu` alone could let a
  `completeFill` land between the bitfield swap and the cache copy and mark pre-mutation
  content on the new field.
* `copyIntoCache` skips the pwrite while `Cached.xfer` is nonzero (a peer sendfile or FUSE read
  of the cache fd): mixing new write-through bytes into an in-flight copy would let the peer
  mark a torn piece filled.
* `mf_read` holds `xfer` from the size sample through the cache pread, so a cull cannot hole a
  piece between the bit check and the pread, including while a straddling read hydrates the next
  piece past the 10 s recency window. `Store.beginXfer` claims `xfer` lock-free on uncontended
  reads via a `seq_cst` Dekker handshake against `Cached.content_active`, falling back to
  `content_mu` only when a content mutator is active. On a warm hit that same `file.mu` window
  resolves the cache fd (`Store.readServedHeld`); the lock is dropped before the pread, and the
  pread does not take a second `xfer` claim or a second `file.mu` trip. A miss unlocks before
  `ensureRange`, which takes the lock itself per fill.
* `Store.punchPiece` takes the same content lock as the copy, so a cull cannot hole a piece
  between the write-through pwrite and its mark.
* `Store.truncateCacheFd` refuses to cut a live cache descriptor while a peer `/data` send
  (`Cached.xfer`) is streaming from it.
* `Cached.xfer` also pins the bitfield's storage and cache descriptor across active transfers.
  Cold-miss bit probes in `ensureRange`, `hydratePiece`, and `hydrateRange` lock `file.mu`
  (`Store.bitSet`) so concurrent `finishPiece`/`copyIntoCache` updates on adjacent bits in the
  same byte never race, while any path that would replace the field (`reconcile`, `mf_write`'s
  grow, `mf_truncate`, `cacheFillIdentified`) takes the in-place route while a transfer is claimed
  (`Cached.xferBusy`): clear the bits of the current buffer rather than `resize` or swap it, since
  both free the allocation. A grow defers the reallocation (appended pieces
  refill); a shrink or rewrite still clears the marks, so nothing past the new end is served. The
  recorded size follows the origin in both directions regardless: `mf_read` bounds a request by
  the entry's size, and a warm read reaches the entry through `fileForRead`'s `lookupRef` hit
  without stat'ing the origin, so a size left at the pre-truncate length would answer EOF for bytes
  the client had just `ftruncate`d into existence. An undersized bitfield costs a re-hydrate; a
  short read costs the client the data. The deferred reallocation lands on the next size or
  identity change that finds no reader.

Further misses on the writing node take the origin (`hydratePiece` in src/fuse_fs.zig). A fill
discarded by a concurrent write-through retries once from the origin, then fails the read with
EIO rather than spinning while writers keep landing.

### Two writers, and UMA

Two writers on the same path: the last `pwrite` on NFS wins. There is no cluster lock. The other
node's cache drops marks on the next open or read once it observes a newer origin mtime or a
different inode (`Store.getIdentified`); until that stat, a warm read of already-cached pieces
can still serve the previous write. Ingest on one node; everyone else reads. A second copy of a
model gets a new path.

The kernel page cache is off (`direct_io`) because it is UMA RAM shared with the GPU. mmap of
FUSE files will fail and engines fall back to `read`. `--kernel-cache` turns it back on if you
need mmap and the file fits in RAM.

---

## Command details

The [README](../README.md) has the command list. What each one reads and refuses:

### `status`

Prints the daemon's `status.json` from the cache dir (0600, so another uid gets EACCES rather
than a live/dead verdict). It is retired on two axes, so a monitor keying on this command's exit
code cannot be lied to:

* **Crashed.** A missing file, or a leftover naming an exited pid.
* **Wedged.** A live pid whose heartbeat is more than 120 s old: a hung daemon keeps its pid but
  stops rewriting the artifact. 120 s covers twelve 10 s ticks.

Age prefers `boot_s` (CLOCK_BOOTTIME, comparable across processes on this machine and still
advancing across a suspend) so an NTP step or admin clock set cannot flip the verdict and a
host that slept cannot leave a wedged daemon's artifact reading fresh. A leftover from the
previous boot (`boot_s` ahead of now, that clock having reset) is stale even when pid reuse
keeps the pid check green. Artifacts from builds before `boot_s` age on `mono_s`
(CLOCK_MONOTONIC), and older ones on wall-clock `now_s`; the wall arm takes the
same symmetric gap for a future stamp, so a leftover stamped ahead of the host
clock (restored VM, corrected RTC) retires instead of saturating to age 0.

| Group | Fields |
|---|---|
| Liveness | `id`, `pid`, `uptime_s`, `now_s`, `mono_s`, `boot_s` |
| Topology | `peers`, `piece`, `inflight` (HTTP handlers) |
| Saturation | `cache_free_pct`, the same sample culling runs on; `-1` when statfs fails, i.e. culling suspended |
| Origin health | `origin_down`, 1 while an EIO/ESTALE/ETIMEDOUT getattr/open/stat, write, origin pread, lease publish, or `.cluster` walk has not yet recovered |
| Lifetime counters (`stats`) | reads/writes with errors, warm-cache reads (`reads_warm`), open failures (`opens_err`) and failed post-create warmups (`create_warmup_err`), cumulative read/write/peer-HTTP durations in ns (`http_nanos` covers `/have` `/data`, not `/ping`), piece fills by source with byte totals including `bytes_to_peer`, per-tier fill failures (including origin hydrations done to serve a peer), `probe_err`, `lease_err`, `meta_err`, pieces culled, `http_ok`, rejected auths, `http_405`, 5xx replies, malformed request heads, connections dropped at the inflight cap, and `serve_verify_fail` |

On a terminal, or with `-o text`, that document is a `field` / `value` table and `stats` is flattened to `stats.<name>`. A pipe, or `-o json`, prints the file bytes unchanged: one object, not an items envelope.

### `peers`

Lists every lease in `origin/.cluster` with its addresses and whether it is still live, using
the same `walkLeases` walk `Catalog.refresh` uses: dot-prefixed names skipped, O_NOFOLLOW,
corrupt entries skipped. Rows sort by lease file name and each row's addresses by ip then port
(`addrTieLess`), so NFS readdir and a mixed-fleet document's `getifaddrs` order cannot change
the listing. A terminal, or `-o text`, prints those rows as a table. A pipe, or `-o json`,
streams one JSON object per lease (`id`, `until`, `live`, `addrs`) and writes nothing when
the cluster is empty. There is no page size.

An unreachable `--origin`, or a regular file at `--origin`, exits 1 for mount, peers, verify,
dupes, and pull (`resolveOriginDir` in src/main.zig; `cmdPull` gates on it before any network
request). An existing origin with no `.cluster` dir yet lists as empty and exits 0. An
unreadable `.cluster` (EIO, ENOTDIR, EACCES) exits 1 with the
reason on stderr (`cmdPeers`), so a pipe cannot read the failure as an empty fleet. `dupes --all`
applies the same split to `origin/.cluster/manifests` (`cmdDupesAll`). JSON for that scan is
one object (`manifests`, `pieces`, `identical_pairs`, `shared_pairs`), including zeros when
the directory is missing: the names are digests, so the result cannot be paged. With paths,
JSON mode streams one record per file and one per overlap. Text mode keeps the line report.

### `pull`

Downloads one Hugging Face model revision onto the origin, where the mounts then serve it. The
recursive tree listing for the revision names every file and its size; files already present at
that size are skipped, so a rerun resumes, and each download lands as `<name>.part` then takes
its real name only once the body is complete. `stagePartial` (src/hf.zig) creates that part
file at 0600 and `fchmod`s the fd to the same mode, so the caller's umask and a leftover
0644 part cannot widen it, and the rename keeps the mode. Directories stay 0755 so every
mount can still walk them.

`--revision` takes a branch, tag, or commit (default `main`); `--dest` sets where under the
origin the files land (default: the repo id, and an explicit empty `--dest ""` is refused rather
than publishing at the origin root). The token comes from `HF_TOKEN`, else
`$HF_HOME/token`, else `$XDG_CACHE_HOME/huggingface/token`, else `~/.cache/huggingface/token`, and travels as a privileged header that `fetchWithTimeout`
(src/httpfetch.zig) sends only on the first request, so it is
dropped on the redirect to the signed CDN host. There is no token flag because argv is
world-readable, and core dumps are disabled for the run when a token is in play.
JSON output (`-o json`, or a pipe) is one object: `repo`, `revision`, `dest`, `pulled`,
`bytes`, `skipped`, and `changed`. `changed` is false when this run wrote no file, and the
command still exits 0. Text output stays the one-line summary. A branch tip can move
between runs; a commit revision converges to the listed sizes. There is no idempotency key.

`HF_HOME`, `XDG_CACHE_HOME`, and `HOME` are trimmed of surrounding spaces, tabs, CR, and LF; an empty
`HF_HOME` falls through to an absolute `XDG_CACHE_HOME` (`huggingface/token` under it, the
same root huggingface_hub honors, with a relative value counting as unset per the XDG
basedir spec) and then to `HOME`. Tokens are trimmed the same way, but embedded CR or LF
is refused with exit 1 before downloading (`loadToken` src/hf.zig). A missing or empty token
file permits anonymous pulls; unreadable files, files over 4096 bytes, and overlong token
paths fail before any network request. Allocation failures propagate rather than silently
selecting anonymous access. A nonempty `HF_TOKEN` takes precedence over the token file.

Everything the endpoint returns is untrusted: repo ids and refs are held to a URL-safe charset
with no `.`/`..` segments, file names are percent-encoded into the download URL, and every
listed path passes `relOk` and `relIsCluster` against the joined destination before it reaches
the origin (`cmdPull` src/main.zig, src/hf.zig).

Every non-200 answer is classified before it reaches the report, on the same terms `modelfs
update` classifies a GitHub answer: a 404 is a repository the hub will not show an anonymous
caller (`RepoNotFound`), a 401 or 403 is a credential it would not take (`ListingDenied`,
`DownloadDenied`), and a 429 is the rate limit an anonymous fleet behind one address runs into
(`ListingRateLimited`, `DownloadRateLimited`); everything else reports as one reachability
failure (`ListingFailed`, `DownloadFailed`). The per-file download takes the same split as the
listing that preceded it, so a token or a rate limit that changes partway through a run is
named the same way whichever request hit it (`listingError` / `downloadError` src/hf.zig,
`pullFetchHint` src/main.zig).

```mermaid
flowchart TD
    start["modelfs pull owner/name @revision --dest"] --> token{"HF_TOKEN or the huggingface token file?"}
    token --> "|yes|" listing["GET the revision tree; token rides a privileged header,<br/>sent on the first request only, never on a redirect"]
    token --> "|no|" anon["anonymous GET tree"]
    listing --> parse["parseTree: files only, every path through<br/>relOk + relIsCluster against the destination"]
    anon --> parse
    parse --> have{"lstat: regular file already at the listed size?"}
    have --> "|yes|" skip["skip; a rerun resumes here"]
    have --> "|no|" get["GET resolve URL into name.part (O_NOFOLLOW, O_TRUNC)"]
    get --> size{"bytes landed == listed size<br/>and == listed lfs.oid sha256?"}
    size --> "|yes|" rename["rename part onto the real name"]
    size --> "|no|" refuse["refuse the file; rerun refetches it"]
```

### `update`

Finds the live daemon the same way `status` does (`status.json` pid plus the 120 s heartbeat
under `--cache` / `MODELFS_CACHE`) and asks that process to replace its image without
unmounting. A missing, stale, or dead `status.json` is a named exit 1.

The kernel FUSE connection and the peer listen fds stay open across the exec, and serving
identity (origin, cache, piece size, node id, listen port, advertise/seeds, watermarks, io mode,
cluster PSK, log level) is reconstituted from a sealed memfd, so the PSK never appears on argv
(`cmdUpdate` src/main.zig; `execHandover` / `attach` src/fuse_fs.zig; codec src/handover.zig).
The replacement preserves the daemon's effective log level rather than re-reading its
startup environment or the update command's `--log`. State from older images without a
log-level field retains the previous handover default of `info`. Both encoding and decoding
require watermarks to satisfy `100 >= brun > bcull > bstop >= 0`, matching startup validation.
Decoding also refuses (`checkKnobs` in `src/handover.zig`) a zero piece or listen port, an id
failing `discover.validId`, and advertise/seed addresses that are not dialable dotted quads with
a nonzero port — the mount-knob subset no accepted mount encodes — so a tampered blob fails at
the memfd read instead of after layout. Decoding (and encoding) also refuse a PSK outside `proto.min_psk_bytes`..`proto.max_psk_bytes`
(`error.PskTooShort` / `error.BadPsk` in `src/handover.zig`), mirroring `loadPsk`, so a blob
carrying a brute-forceable secret cannot become the live bearer after an update. The replacement
image re-applies the mount dependent-path gate (`refused_overlap_names` in `src/main.zig`) on
current realpaths before serving: a symlink repointed between images cannot put the new daemon
serving or filling through its own mount.
Filesystem paths retain their exact bytes: the JSON codec writes valid UTF-8 as strings and
non-UTF-8 paths as byte arrays, and accepts both on decode. This covers origin/cache/mount,
cached inode and open-handle paths, and the replacement binary path in `update.req`.
NFC and NFD spellings remain distinct.

`update.req` and `update.ack` are read through one cap, `handover.req_max_bytes`, on both
sides. The writer's binary path is a `PATH_MAX` string before JSON escaping, so a cap the
replacement image reads under cannot be the one the CLI polls against: a read that stops short
adopts no token, writes no ack, and turns a swap that already happened into a 30 s timeout
report. A missing request file is the SIGUSR2 replay case and is quiet; a read or decode that
fails on a file that is there names the path and the error, as does a failed copy of the decoded
token into `State.update_token` (`adoptUpdateToken` in `src/main.zig`), which otherwise adopts
no token and writes no ack for the same 30 s timeout with no line naming why. The daemon also refuses a request
the cache root's owner is not: the uid comes from the fd it read, and `handover.reqOwnerOk`
admits the daemon's own uid and root only, so a local uid that can create the name in a
group- or world-writable cache root cannot make the daemon exec a binary of its choosing with
the cluster PSK in the handover state blob.

The swap is journaled from both sides, because an exec leaves no other trace: the outgoing
image logs `handover: execing into <bin> to serve <mount> (listen :<port>)` as its last line
(the binary path through `proto.displayName`, since it came from the request file), and the
replacement logs `handover: serving <mount> origin=... cache=... id=... piece=... listen=...
nodes=N opens=M` before `attach`, which never returns while the mount is up. The pair is what
distinguishes a handover in the journal from a daemon that died and was restarted, and the
restored counts say how much of the previous image's state came across.

Two things make that possible:

* **The daemon speaks libfuse's low-level API.** The high-level API keeps the inode table
  privately and aborts on an inode it does not know, which is exactly what the replacement image
  inherits from the kernel. So the ino/path/nlookup and fh/path tables are modelfs's own
  (`State.nodes`, `State.opens`) and travel in the handover state.
* **The connection's `FUSE_INIT` request is captured verbatim off the wire** (`captureInit`) and
  replayed into the new session (`replayInit`) with the reply dropped. The kernel sends INIT
  once per connection and libfuse answers every request with EIO until it has seen one; nothing
  derived from that request round-trips, so it is kept as bytes.

`modelfs update` checks GitHub Releases (`update.default_repo` or `--repo`), verifies the platform asset against `SHA256SUMS`, requires the staged bytes to pass the build-time hardening bar (`verifyHardenedElf` in `src/elf_check.zig`: PIE, full RELRO/BIND_NOW, RW GNU_STACK, no RPATH/RUNPATH; `replaceVerifiedPath` in `src/update.zig`), and atomically replaces `/proc/self/exe` (the staged `<dest>.tmp.<pid>` file is created `O_EXCL|O_NOFOLLOW` on an owned fd and fsynced before the hardening check, so a pre-planted staging name fails closed and never reaches the rename). The version comparison is an order, not an equality: `update.runningIsNewer` compares the running build and the release tag by semver precedence (after dropping one leading `v` from the tag), and a tag at or behind the running version installs nothing, so a development tree or a backported patch is never downgraded by the release channel. `Verdict.ahead` carries that answer, and it is reached before an asset name is resolved, so the asset download is never spent. A version either side cannot parse answers nothing and falls through to the install path. With `--check`, it reports whether an update is available without installing. With `--reload`, it skips the release check and directly triggers the daemon process-image handover below. When an update replaces the binary on a system running a live mount, it automatically proceeds to the process-image handover so the live daemon adopts the new binary without dropping the mount.

The only credential it takes is `GITHUB_TOKEN`, from the environment and nowhere else: there is
no token flag and no token file, because argv is world-readable and the value rides the
first request only as a privileged header (`githubBearer` src/update.zig,
`fetchNoRedirectLeak` src/httpfetch.zig; a redirect hop never downgrades an https first hop to http, so no leg of a release or pull fetch crosses the network in cleartext after a TLS start). It is trimmed like every
other secret, an empty one is no token, and a value over 4096 bytes or one holding an interior
CR or LF is refused with the name and the cap rather than dropped, so an operator who set one
is never answered as an anonymous caller. When a token is in play, core dumps are disabled
for the run (`disableCoreDumps` in `src/main.zig`) and the bearer buffer is wiped on exit,
the same gates `modelfs pull` applies to the HF token. Unset, every request is
anonymous and GitHub's unauthenticated rate limit applies, which is the usual reason a fleet
of hosts behind one address starts seeing refusals. The release list, the checksum sidecar,
and the asset are fetched through one request builder, and each answer is classified before it
reaches the report: a 404 (no such repository, or one the API will not show an anonymous
caller), a 401 or 403 (a credential the API would not take), and a 429 are named as
themselves, and only the rest report as an unreachable endpoint (`statusError` src/update.zig,
`updateFetchHint` src/main.zig). Whatever the token carries is the GitHub account's, and the
only API it reaches is the release list and the two release assets; `--reload` makes no
request at all and needs no token.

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

Teardown of a replaced image rides the `auto_unmount` helper the original mount left behind.
`scripts/test_hot_reload.sh` drives the whole path on a live mount.

---

## Configuration rules

The [README](../README.md) lists the flags. These are the rules behind them.

### Environment

`MODELFS_ORIGIN`, `MODELFS_CACHE`, `MODELFS_PSK`, and `MODELFS_ID` (mount and `config`, like
`--id`) set the same values as their flags. `MODELFS_PSK_VALUE` carries an inline secret that no
flag accepts. `MODELFS_LOG` and `--log` move the log ceiling (`err`, `warn`, `info` default,
`debug`) on every command. An explicit flag always wins.

Every `MODELFS_*` value is trimmed of surrounding whitespace (`envValue` in src/main.zig), so an
EnvironmentFile trailing space or a copied path with a newline cannot become the path, and an
empty or whitespace-only value counts as unset.

Both PSK sources trim the same way (`loadPsk`), with one deliberate exception: a whitespace-only
`MODELFS_PSK_VALUE` is refused as empty rather than falling through to the PSK file, matching
the file form, so an EnvironmentFile newline cannot start a node that then 401s every peer.
`MODELFS_PSK_VALUE` also cannot be combined with `--psk` or `MODELFS_PSK` on mount (and on
`config`, which shares mount's scope), which would otherwise silently prefer the inline secret.
Flag-carried paths are not trimmed: a whitespace-only `--origin`/`--cache`/`--psk` takes the
same missing-value refusal as an empty one (`refuseEmpty` in `src/main.zig`), while a real
flag value keeps its spelling exactly as typed.

### Required values

`mount`, `peers`, `pull`, `verify`, `dupes`, and `pin`/`unpin` each name a mount the path is
relative to, so each refuses a missing `--origin` with `needs --origin (or MODELFS_ORIGIN)` and
exits 2 before it touches the origin or the cache. `pin`/`unpin` used to pass the absent origin
to `Store.init` as `""`, which wrote a pin marker into whichever cache the default named and
answered `pinned` for a file the live mount still culls: an operator who omitted `--origin` got
a pin that protected nothing. JSON for `pin` and `unpin` is one object (`path`, `pinned`,
`changed`). `changed` is false when `pinExists` already matched the request, and the command
exits 0. `setPin` still rewrites or unlinks the marker.

Any other `MODELFS_*` name is refused as a typo'd knob on every command. That is why the harness
and drill scripts keep their knobs outside this namespace (`MF_TEST_*`, `MF_DRILL_*`). The
namespace is the `env_knobs` table in src/main.zig: `checkKnownEnv` refuses every name outside
it and `parseArgs` applies every name in it, so an accepted variable can never go unread.

### Reading the effective configuration

`modelfs config` (`cmdConfig` in src/main.zig) prints every knob a mount would run with, one
`key = value (source)` line each, the source being the flag, the variable, or `(default)`. The
value alone cannot answer whether the environment was read at all, so `Opts` carries a
`from_env` and a `from_flag` bit per knob (`KnobSet`), set where the value is set, and
`knobSource` reports them in the same precedence order the parser applies. `config` takes the
mount options, so a value can be resolved and checked without starting a mount, and it reads
neither the daemon nor the origin. The inline PSK is reported as set and never printed; a file
PSK is reported by path, which is configuration and not the secret. Two hosts are compared by
`diff`ing the two dumps.

### Addresses and paths

* `--listen [IP:]PORT` picks the port; the IP is ignored, because binding is always all
  interfaces.
* `--advertise IP[:PORT][,...]` replaces the auto-detected NIC list rather than adding to it,
  and falls back to `127.0.0.1` when no NIC qualifies. A defaulted advertise port follows
  `--listen`; every explicit port, including `18080`, is published as written
  (`leaseAddrs` in src/discover.zig) and bound on every unique advertised port
  (`bindAll` in src/peer.zig).
* `--listen`, `--advertise`, and `--seed` all refuse port 0: an ephemeral bind would still
  advertise 0 in the lease.
* `--advertise` and `--seed` also refuse `0.0.0.0` and `255.255.255.255`
  (`isDialableHost`/`isDialablePeerIp` in src/sys.zig). `parseV4` admits them because
  `inet_pton` does, but neither is a unicast address a peer can dial.
* `--seed HOST[:PORT]` bootstraps peers while `origin/.cluster` has no live lease.
* A cache or mountpoint path that exists as a regular file is refused as "not a directory"
  (`ensureDirReal` in src/main.zig), the same class of gate `resolveOriginDir` applies to
  `--origin`.

---

## Logging

The daemon runs in the foreground under systemd `Type=simple`. With `--detach`,
`serve` in src/fuse_fs.zig refuses to serve if `fuse_daemonize` fails, unmounts the
new session, and returns nonzero. An inherited session does not daemonize again.
Journal output has two shapes.

### Per-event lines, failure-only and edge-triggered

A busy read storm must not flood the journal the way per-piece origin fills would. Anything
recurring logs its first failure and its recovery, and rides a counter in between:

| Condition | First failure | Recovery |
|---|---|---|
| Origin I/O outage (EIO/ESTALE/ETIMEDOUT on getattr/open/stat, write, or origin pread during fill, cache fallback, or peer `/data` hydration; not ENOENT) | path and errno | `origin recovered` |
| Origin refusal (ENOSPC/EDQUOT/EROFS/EACCES/EPERM from any origin call, including the direct `create` and `truncate` opens) | path, syscall, and errno | `origin refusals recovered` |
| Discovery-tick lease publish | `lease publish failed` | `lease publish recovered` |
| `.cluster` walk unreadable | `cluster leases unreadable` | `cluster leases recovered` |
| Accept loop | `accept failed` | `accept recovered` |
| `/have` probe to a peer, per peer (a 404 counts as answering) | `peer <ip>:<port> /have probe failed` with the error class | logged on the next success |
| Cache-filesystem statfs (suspends culling) | logged | `culling resumed` |

The lease-publish and `.cluster`-walk failures feed the same `origin_down` flag as FUSE I/O
(`tickCluster` in src/fuse_fs.zig), so an idle node with a dead origin is visible without
waiting for a FUSE getattr. A refusal is not an outage and leaves `origin_down` at 0: it gets
its own edge-triggered line so `writes_err` climbing on the tick line can be traced to a full,
quota-exhausted, read-only, or permission-denied origin instead of only to a counter.

Unauthorized peer requests, failed piece fetches (with `ip:port` and the error), and cache
errors log per event. `pin` and `unpin` each land one info line, so "why is this file never
culled" is answerable from the journal. Cull watermarks are validated once at flag parse, not
per sample.

### The `tick:` line

One line per discovery interval, only while some counter moved, so an idle node logs nothing.
Membership changes log `cluster peers N -> M` even when counters are idle, so losing the fleet
reaches the journal without waiting for the next fill.

The tick line carries the only latency signal there is:

| Field | Meaning |
|---|---|
| `rd_us` / `wr_us` | average wall time of a FUSE read/write over the interval, using `reads_completed` / `writes_completed`, computed by `meanPerOp` as one widened division (`total / (count * unit)`). Dividing by the unit first would publish 0 for any average below one displayed unit. These count every timed handler, including caller errors excluded from the service-health outcome counters. Null-buffer requests are neither timed nor counted |
| `fsync_us` | average origin fsync/fdatasync time for FUSE requests, including failed attempts, over `fsync_completed`. Published cumulatively as `fsync_nanos` and `fsync_completed` in status.json. Path-policy rejections are neither timed nor counted |
| `http_us` | average `/have`+`/data` handler time, over `http_completed`. Includes misses, invalid ranges, failures, and interrupted sends. `/ping` and requests rejected before entering a handler are neither timed nor counted |
| `fill_ms peer/nfs` | average per-piece hydration stall by tier. A miss blocks the reader for one whole piece, so this is how "reads got slow" is diagnosed from the journal |
| `md_us` | interval **total** (these handlers count wall time, not calls) of the getattr/open/statfs latency counters, so a metadata storm is visible in a window where no data read moved. The three publish separately in status.json. The sum is saturating, for the reason `meanPerOp` gives: an interval that hits all three handlers can add past `u64`, which would otherwise take the whole tick line down |

The line also carries the two saturation gauges, which are levels rather than interval deltas
and are the same readings status.json publishes under the same names: `cache_free_pct` (the
sample culling runs on, `-1` when the cache filesystem could not be stat'ed, so culling is
suspended) and `inflight` (peer HTTP handlers currently running, against the cap whose
saturation `httpdrop` counts). A journal reader can therefore say whether reads slowed because
the cache was full or the listener was saturated.

Both gauges are levels, so they do not by themselves fire a tick: the line above prints only
while some counter moved. Two lines cover the disk-pressure and saturation moves a quiet node
makes on its own:

| Line | When |
|---|---|
| `cache culling started at N% free on <cache> (brun B bcull C bstop S)` / `cache hard culling at N% free ... (bstop S)` / `cache culling stopped at N% free ... (brun B)` | one per `cull.phase` edge in `cullLoop` src/fuse_fs.zig, so a cache filling toward `bcull` is visible before anything is punchable. Hysteresis makes the edges rare |
| `peer http: refused connection from <ip:port>; N handlers already inflight (cap 16)` | a connection closed unaccepted at `Server.max_inflight`, rate-limited to one per `auth_warn_min_gap_ms` on its own `claimDropWarn` slot, the same bound the 401 and 405 lines use. `httpdrop` keeps the exact count |


And the counters worth knowing by name:

| Counter | What it says |
|---|---|
| `reads_warm` | fully cached FUSE reads. Hit rate is `reads_warm / reads_ok` |
| `opens_err` | FUSE opens that failed for a service reason: a cache entry the daemon could not build (allocation failure, answered to the client as `ENOMEM`) or an origin size it cannot read (`EIO`). Every FUSE read traverses an open, so this is where a mount whose entry allocations fail shows up; the read-side twin of the same failure is `reads_err`, and the two now move together. A failed origin stat is *not* counted here: that is `meta_err`. Published in status.json and on the `tick:` line beside the read counters |
| `create_warmup_err` | cache-entry warmup failures after a create already landed on the origin. The create syscall succeeds, so this is kept apart from `opens_err`: an engine looping create/write on a mount that cannot hold entries is visible as a rising counter rather than one warning per create |
| `fsync_ok` / `fsync_err` | successful/failed origin fsync/fdatasync attempts through FUSE, separate from write outcomes. Errors include origin open failures such as ENOENT; infrastructure failures also feed `origin_down` and its path/errno log through `Store.noteOriginIo` in src/store.zig |
| `probe_err` | `/have` probes that failed for a reason other than a healthy 404: a dead peer, PSK drift, a malformed reply. The signature of a cluster silently degraded to NFS-only |
| `httpok` / `serve_mib` | accepted `/have` 200 and `/data` 206 headers and their advertised bytes (`Content-Length`), not confirmation of complete body delivery |
| `http_send_err` | `/have` and `/data` responses interrupted during header or body sending, counted once per transfer, including deadline expiry and cache-read or allocation failures after the success header. Published under the same name in status.json; investigate the matching `dropping peer transfer` / `dropping connection` warnings for the path, offset, and failure. These are not 5xx replies and may overlap `httpok` |
| `http_completed` | completed timed `/have` and `/data` handlers, regardless of reply status or send outcome; paired with `http_nanos` in status.json and used as the `http_us` denominator |
| `httpbad` | connections dropped for incomplete or unroutable request heads, plus requests answered with HTTP 400; published as `http_malformed` in status.json |
| `httpdrop` | connections closed because all inflight slots were taken: the server refusing work under saturation |
| `http405` | requests refused for method. The journal line is deduplicated on the same window as the 401 warn and echoes the method through `proto.displayName`, since a PSK holder picks that token |
| `meta_err` | getattr/open/readdir origin-infrastructure failures (EIO/ESTALE/ETIMEDOUT), so an `ls` during an NFS outage does not look like a slow-but-healthy `md_us` interval |
| `lease_err` | discovery ticks with a failed lease publish or cluster refresh; increments once even when both fail (`tickCluster` src/fuse_fs.zig) |

---

## What did not ship

- Origin-less two-node (no shared dir)
- Content-addressed dedup (Level 2) and CDC (Level 3): **shelved/dormant**, not merely unbuilt.
  Level 1 integrity shipped ([Piece integrity](#piece-integrity-blake3-level-1))
- Full-file background stripe
- Sparse-file hydrate / FUSE passthrough (the agent stays in the I/O path; `direct_io` is the
  default)
- cachefilesd stacked on FUSE (FUSE is not an FS-Cache client)
