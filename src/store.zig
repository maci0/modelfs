//! Local piece cache: per-file bitfields, persisted sidecars, hydration claims,
//! pinning, hole-punch culling (in-memory and disk-only), and CLI verify/dupes
//! path helpers (`cacheMetaPath`, `sidecarPieceSize`, `manifestPath`, `manifestsDirPath`).
const std = @import("std");
const piece = @import("piece.zig");
const proto = @import("proto.zig");
const cull = @import("cull.zig");
const sys = @import("sys.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const c = @import("c.zig").c;

/// Daemon liveness artifact at the cache root; the discovery tick writes it
/// and `modelfs status` reads it. Not a piece sidecar (`data/`, `meta/`, `pin/`).
pub const status_file = "status.json";

/// Process-lifetime atomic counters (bumped concurrently by FUSE, peer HTTP,
/// and background workers), published in status.json and one summary log line
/// per discovery tick while anything moved (steady-state work stays out of logs).
pub const Stats = struct {
    /// FUSE read outcomes. `reads_err` counts service failures only (origin stat,
    /// entry OOM, hydration, cache read), excluding caller misuse (traversal, bad offsets, EISDIR).
    reads_ok: std.atomic.Value(u64) = .init(0),
    reads_err: std.atomic.Value(u64) = .init(0),
    /// Fully-cached FUSE reads (skipped `ensureRange`; cache served range).
    /// Hit rate = `reads_warm / reads_ok`.
    reads_warm: std.atomic.Value(u64) = .init(0),
    bytes_read: std.atomic.Value(u64) = .init(0),
    /// Cumulative `mf_read` wall time across all ops (warm path pays two clock reads);
    /// divided by attempted reads gives tick average read latency.
    read_nanos: std.atomic.Value(u64) = .init(0),
    reads_completed: std.atomic.Value(u64) = .init(0),
    /// Service-side FUSE open failures (entry allocation failure or unreadable origin
    /// size); open-side twin of `reads_err` so allocation failures surfaced at open
    /// move status.json and the tick line.
    opens_err: std.atomic.Value(u64) = .init(0),
    /// Cache-entry warmup failures after `mf_create` succeeded on origin; counted
    /// separately from `opens_err` because the client's create syscall still succeeds.
    create_warmup_err: std.atomic.Value(u64) = .init(0),
    writes_ok: std.atomic.Value(u64) = .init(0),
    writes_err: std.atomic.Value(u64) = .init(0),
    bytes_written: std.atomic.Value(u64) = .init(0),
    /// Cumulative `mf_write` wall time; drives tick `wr_us` (origin/NFS write stalls).
    write_nanos: std.atomic.Value(u64) = .init(0),
    writes_completed: std.atomic.Value(u64) = .init(0),
    fsync_ok: std.atomic.Value(u64) = .init(0),
    fsync_err: std.atomic.Value(u64) = .init(0),
    fsync_nanos: std.atomic.Value(u64) = .init(0),
    fsync_completed: std.atomic.Value(u64) = .init(0),
    /// Metadata op latencies (ns) for `getattr`, `open`, and `statfs`.
    getattr_nanos: std.atomic.Value(u64) = .init(0),
    open_nanos: std.atomic.Value(u64) = .init(0),
    statfs_nanos: std.atomic.Value(u64) = .init(0),
    /// Piece hydration outcomes by source: peer fetch vs origin pread.
    fills_peer: std.atomic.Value(u64) = .init(0),
    fills_origin: std.atomic.Value(u64) = .init(0),
    bytes_from_peer: std.atomic.Value(u64) = .init(0),
    bytes_from_origin: std.atomic.Value(u64) = .init(0),
    /// Content-Length of accepted `/have` 200 and `/data` 206 replies, counted when
    /// status goes on the wire (before body drain, avoiding client races). Truncated
    /// sends keep the count and log a warning.
    bytes_to_peer: std.atomic.Value(u64) = .init(0),
    /// Cumulative piece-fill wall time by tier (claim through cache write),
    /// including peer-serving origin hydrations.
    fill_peer_nanos: std.atomic.Value(u64) = .init(0),
    fill_origin_nanos: std.atomic.Value(u64) = .init(0),
    /// Fill failures by tier: peer fetch failed (fell through to origin or EIO),
    /// origin read failed, cache write failed, or peer bytes failed digest verification
    /// (`fill_err_verify`: discarded and refilled from origin).
    fill_err_peer: std.atomic.Value(u64) = .init(0),
    fill_err_origin: std.atomic.Value(u64) = .init(0),
    fill_err_cache: std.atomic.Value(u64) = .init(0),
    fill_err_verify: std.atomic.Value(u64) = .init(0),
    /// Peer `/data` replies dropped after cached bytes failed at-rest digest checks
    /// (holes, bit rot, local tamper); fetcher falls back to another peer or origin.
    serve_verify_fail: std.atomic.Value(u64) = .init(0),
    /// `/have` probe failures other than 404 misses (dead peer, auth mismatch,
    /// malformed reply), exposing silent degradation to NFS-only.
    probe_err: std.atomic.Value(u64) = .init(0),
    /// Discovery-tick lease publish write/rename failures (1 per failed publish);
    /// surfaces dead-origin outages on idle nodes in tick logs, not just `origin_down`.
    lease_err: std.atomic.Value(u64) = .init(0),
    /// Origin-infrastructure failures (EIO/ESTALE/ETIMEDOUT) in `getattr`/`open`/`readdir`,
    /// distinguishing NFS outages from slow metadata (`md_us`).
    meta_err: std.atomic.Value(u64) = .init(0),
    pieces_culled: std.atomic.Value(u64) = .init(0),
    /// Peer HTTP server outcomes: accepted `/have` 200 and `/data` 206 (`http_ok`),
    /// rejected bearer tokens, and 5xx replies.
    http_ok: std.atomic.Value(u64) = .init(0),
    http_unauthorized: std.atomic.Value(u64) = .init(0),
    http_5xx: std.atomic.Value(u64) = .init(0),
    http_send_err: std.atomic.Value(u64) = .init(0),
    /// Connections dropped for incomplete/unroutable heads plus HTTP 400 replies;
    /// counted once without per-rejection warnings (unbounded by the inflight cap).
    http_malformed: std.atomic.Value(u64) = .init(0),
    /// Connections closed unaccepted because all inflight slots were taken,
    /// surfacing server saturation in status.json and tick logs.
    http_dropped: std.atomic.Value(u64) = .init(0),
    /// Unsupported HTTP methods (non-GET); warn-deduplicated, counted per hit.
    http_405: std.atomic.Value(u64) = .init(0),
    /// Cumulative `/have` and `/data` handler wall time (drives tick `http_us`).
    /// Excludes 401, 405, malformed heads, and `/ping` so health checks do not emit
    /// idle tick lines.
    http_nanos: std.atomic.Value(u64) = .init(0),
    http_completed: std.atomic.Value(u64) = .init(0),

    /// Snapshot of all counters for tick diffs and `status.json`. Single source of
    /// truth: `snap()` and `statusJson` iterate its fields generically, so adding a
    /// counter only requires declarations here.
    pub const Snap = struct {
        reads_ok: u64 = 0,
        reads_err: u64 = 0,
        reads_warm: u64 = 0,
        bytes_read: u64 = 0,
        read_nanos: u64 = 0,
        reads_completed: u64 = 0,
        opens_err: u64 = 0,
        create_warmup_err: u64 = 0,
        writes_ok: u64 = 0,
        writes_err: u64 = 0,
        bytes_written: u64 = 0,
        write_nanos: u64 = 0,
        writes_completed: u64 = 0,
        fsync_ok: u64 = 0,
        fsync_err: u64 = 0,
        fsync_nanos: u64 = 0,
        fsync_completed: u64 = 0,
        getattr_nanos: u64 = 0,
        open_nanos: u64 = 0,
        statfs_nanos: u64 = 0,
        fills_peer: u64 = 0,
        fills_origin: u64 = 0,
        bytes_from_peer: u64 = 0,
        bytes_from_origin: u64 = 0,
        bytes_to_peer: u64 = 0,
        fill_peer_nanos: u64 = 0,
        fill_origin_nanos: u64 = 0,
        fill_err_peer: u64 = 0,
        fill_err_origin: u64 = 0,
        fill_err_cache: u64 = 0,
        fill_err_verify: u64 = 0,
        serve_verify_fail: u64 = 0,
        probe_err: u64 = 0,
        lease_err: u64 = 0,
        meta_err: u64 = 0,
        pieces_culled: u64 = 0,
        http_ok: u64 = 0,
        http_unauthorized: u64 = 0,
        http_5xx: u64 = 0,
        http_send_err: u64 = 0,
        http_malformed: u64 = 0,
        http_dropped: u64 = 0,
        http_405: u64 = 0,
        http_nanos: u64 = 0,
        http_completed: u64 = 0,
    };

    // Require every Stats counter to have a Snap field so none are silently omitted.
    comptime {
        for (@typeInfo(Stats).@"struct".field_names) |name| {
            if (!@hasField(Snap, name)) @compileError("Stats." ++ name ++ " has no Snap counterpart; the counter would never be published");
        }
    }

    pub fn snap(self: *const Stats) Snap {
        var out: Snap = .{};
        inline for (@typeInfo(Snap).@"struct".field_names) |name| {
            @field(out, name) = @field(self.*, name).load(.monotonic);
        }
        return out;
    }
};

/// Unlinks an artifact, warning on errors other than ENOENT (stale artifacts can
/// resurrect on same-size recreate). Shared by `forget`, `distrust`, and reaper purges.
fn unlinkOrWarn(path_z: [*:0]const u8, what: []const u8, rel: []const u8) void {
    const rc = sys.unlink(path_z);
    if (rc != 0 and rc != -c.ENOENT)
        std.log.warn("cannot remove cached {s} for {s} (errno {d})", .{ what, rel, -rc });
}

/// Origin file identity detecting same-size rewrites invisible to size-only
/// reconciliation (remote FUSE or direct origin writes). Optional trailer on
/// `meta/*.pieces` and origin manifests; unknown identity skips the check.
///
/// Uses `(mtime, ctime) + ino`, never mtime alone: NTP steps, stale RTCs, or
/// `utimensat` can leave mtime older or unchanged (looking like NFS lag), whereas
/// kernel-maintained `ctime` advances on every metadata/content change. Legacy
/// 24-byte v1 trailers (`ctime_known = false`) decode under mtime-only rules for
/// mixed-version fleet compatibility.
const ExchangeSlot = struct { a: []u8 = "", b: []u8 = "", id_a: OriginId = .{}, id_b: OriginId = .{}, epoch_a: u64 = 0, epoch_b: u64 = 0, used: bool = false };

pub const OriginId = struct {
    mtime_sec: i64 = 0,
    mtime_nsec: i64 = 0,
    ino: u64 = 0,
    ctime_sec: i64 = 0,
    ctime_nsec: i64 = 0,
    known: bool = false,
    /// False for v1 (24-byte) trailers or unknown identity; falls back to mtime-only rules.
    ctime_known: bool = false,

    /// Writers emit the v2 layout; readers accept v1 at the trailer sites.
    const encoded_len: usize = piece.manifest_identity_len_v2;
    const encoded_len_v1: usize = piece.manifest_identity_len;

    pub fn fromStat(st: c.struct_stat) OriginId {
        return .{
            .mtime_sec = st.st_mtim.tv_sec,
            .mtime_nsec = @intCast(st.st_mtim.tv_nsec),
            .ino = @intCast(st.st_ino),
            .ctime_sec = st.st_ctim.tv_sec,
            .ctime_nsec = @intCast(st.st_ctim.tv_nsec),
            .known = true,
            .ctime_known = true,
        };
    }

    /// Lexicographic `(sec, nsec)` comparison.
    fn stampLess(a_sec: i64, a_nsec: i64, b_sec: i64, b_nsec: i64) bool {
        if (a_sec != b_sec) return a_sec < b_sec;
        return a_nsec < b_nsec;
    }

    fn stampEql(a_sec: i64, a_nsec: i64, b_sec: i64, b_nsec: i64) bool {
        return a_sec == b_sec and a_nsec == b_nsec;
    }

    /// True when `observed` is a different inode or strictly newer write. Either
    /// advancing stamp counts (handles pinned/stepped mtime via ctime); NFS lag
    /// leaves both stamps older and keeps the entry.
    fn contentChanged(recorded: OriginId, observed: OriginId) bool {
        if (!recorded.known or !observed.known) return false;
        if (recorded.ino != observed.ino) return true;
        if (stampLess(recorded.mtime_sec, recorded.mtime_nsec, observed.mtime_sec, observed.mtime_nsec)) return true;
        // Mixed v1/v2 falls back to mtime-only so legacy manifests still match.
        if (recorded.ctime_known != observed.ctime_known) return false;
        return stampLess(recorded.ctime_sec, recorded.ctime_nsec, observed.ctime_sec, observed.ctime_nsec);
    }

    /// True when `observed` is the same inode with stamps older than `recorded`
    /// (NFS lag or concurrent local write race); a newer ctime disqualifies lag.
    fn strictlyOlderSameIno(recorded: OriginId, observed: OriginId) bool {
        if (!recorded.known or !observed.known) return false;
        if (recorded.ino != observed.ino) return false;
        const mtime_older = stampLess(observed.mtime_sec, observed.mtime_nsec, recorded.mtime_sec, recorded.mtime_nsec);
        // Mixed v1/v2: mtime order alone decides lag.
        if (recorded.ctime_known != observed.ctime_known) return mtime_older;
        const ctime_older = stampLess(observed.ctime_sec, observed.ctime_nsec, recorded.ctime_sec, recorded.ctime_nsec);
        const mtime_newer = stampLess(recorded.mtime_sec, recorded.mtime_nsec, observed.mtime_sec, observed.mtime_nsec);
        const ctime_newer = stampLess(recorded.ctime_sec, recorded.ctime_nsec, observed.ctime_sec, observed.ctime_nsec);
        return (mtime_older or stampEql(observed.mtime_sec, observed.mtime_nsec, recorded.mtime_sec, recorded.mtime_nsec)) and
            (ctime_older or stampEql(observed.ctime_sec, observed.ctime_nsec, recorded.ctime_sec, recorded.ctime_nsec)) and
            (mtime_older or ctime_older) and !mtime_newer and !ctime_newer;
    }

    /// Exact known identity match (used by manifest load so a newer rewrite's
    /// hashes never mix into an entry this node has not reconciled).
    pub fn eql(a: OriginId, b: OriginId) bool {
        if (!a.known or !b.known) return false;
        if (a.ctime_known != b.ctime_known)
            return a.ino == b.ino and stampEql(a.mtime_sec, a.mtime_nsec, b.mtime_sec, b.mtime_nsec);
        return a.ino == b.ino and
            stampEql(a.mtime_sec, a.mtime_nsec, b.mtime_sec, b.mtime_nsec) and
            stampEql(a.ctime_sec, a.ctime_nsec, b.ctime_sec, b.ctime_nsec);
    }

    /// True when this identity is strictly newer than `st`'s mtime or ctime,
    /// meaning a manifest sampled at `st` predates a rewrite (including pinned-mtime
    /// rewrites) and must not populate `Cached.hashes`.
    fn newerThanMtime(self: OriginId, st: c.struct_stat) bool {
        if (!self.known) return false;
        if (stampLess(st.st_mtim.tv_sec, @as(i64, @intCast(st.st_mtim.tv_nsec)), self.mtime_sec, self.mtime_nsec)) return true;
        return stampLess(st.st_ctim.tv_sec, @as(i64, @intCast(st.st_ctim.tv_nsec)), self.ctime_sec, self.ctime_nsec);
    }

    fn write(self: OriginId, out: *[encoded_len]u8) void {
        std.mem.writeInt(i64, out[0..8], self.mtime_sec, .little);
        std.mem.writeInt(i64, out[8..16], self.mtime_nsec, .little);
        std.mem.writeInt(u64, out[16..24], self.ino, .little);
        std.mem.writeInt(i64, out[24..32], self.ctime_sec, .little);
        std.mem.writeInt(i64, out[32..40], self.ctime_nsec, .little);
    }

    /// Appends the v2 trailer at `body.len` in `buf` (caller sizes `buf` for both).
    fn appendTo(self: OriginId, buf: []u8, body: []const u8) []const u8 {
        var trailer: [encoded_len]u8 = undefined;
        self.write(&trailer);
        @memcpy(buf[body.len..][0..encoded_len], &trailer);
        return buf[0 .. body.len + encoded_len];
    }

    /// Floor-carries out-of-range `nsec` into `sec` so planted shared-storage
    /// trailers cannot alias stamps under lexicographic `(sec, nsec)` order.
    /// A carry past an `i64` bound pins to that bound's nearest representable
    /// stamp (`(max, 999_999_999)` / `(min, 0)`) instead of saturating `sec`
    /// alone, which collapsed distinct instants onto one stamp. Kernel stamps
    /// (`0 <= nsec < 1e9`) pass through unchanged.
    fn normalizeStamp(sec: i64, nsec: i64) struct { sec: i64, nsec: i64 } {
        const carry = @divFloor(nsec, 1_000_000_000);
        const rem = nsec -| carry *| 1_000_000_000;
        // Overflow means the true instant lies past every representable stamp;
        // pin to the nearest extreme so distinct overflowed instants stay
        // ordered after (before) all in-range stamps instead of collapsing
        // onto `(bound, rem)` beside exact bound stamps.
        const shifted = std.math.add(i64, sec, carry) catch {
            if (carry > 0) return .{ .sec = std.math.maxInt(i64), .nsec = 999_999_999 };
            return .{ .sec = std.math.minInt(i64), .nsec = 0 };
        };
        return .{ .sec = shifted, .nsec = rem };
    }

    /// Decodes a v2 (40-byte) trailer: mtime, ino, ctime.
    fn read(blob: *const [encoded_len]u8) OriginId {
        const m = normalizeStamp(
            std.mem.readInt(i64, blob[0..8], .little),
            std.mem.readInt(i64, blob[8..16], .little),
        );
        const cs = normalizeStamp(
            std.mem.readInt(i64, blob[24..32], .little),
            std.mem.readInt(i64, blob[32..40], .little),
        );
        return .{
            .mtime_sec = m.sec,
            .mtime_nsec = m.nsec,
            .ino = std.mem.readInt(u64, blob[16..24], .little),
            .ctime_sec = cs.sec,
            .ctime_nsec = cs.nsec,
            .known = true,
            .ctime_known = true,
        };
    }

    /// Decodes a legacy v1 (24-byte) trailer (`mtime`, `ino`; `ctime_known = false`).
    fn readV1(blob: *const [encoded_len_v1]u8) OriginId {
        const m = normalizeStamp(
            std.mem.readInt(i64, blob[0..8], .little),
            std.mem.readInt(i64, blob[8..16], .little),
        );
        return .{
            .mtime_sec = m.sec,
            .mtime_nsec = m.nsec,
            .ino = std.mem.readInt(u64, blob[16..24], .little),
            .known = true,
        };
    }

    /// Decodes a 24-byte (v1) or 40-byte (v2) trailer; other lengths return unknown.
    fn readSized(blob: []const u8) OriginId {
        if (blob.len == encoded_len) return read(blob[0..encoded_len]);
        if (blob.len == encoded_len_v1) return readV1(blob[0..encoded_len_v1]);
        return .{};
    }
};

pub const Store = struct {
    /// Minimum idle window before culling a piece (`cullBatch` picks stale
    /// candidates; `punchPiece` revalidates under `file.mu`).
    const recency_secs: i64 = 10;

    /// Owner-only mode for cached data, sidecars, and pins (`writeFileOwnerOnly`)
    /// so users blocked by origin permissions/FUSE `default_permissions` cannot read them.
    const cache_data_mode: c.mode_t = 0o600;

    /// Owner-only mode for cache dirs (`data/`, `meta/`, `pin/`, nested parents)
    /// to prevent unprivileged listing; leftover 0755 dirs are tightened in
    /// `ensureLayout` (`mkdirAll` leaves existing modes unchanged).
    const cache_dir_mode: c.mode_t = 0o700;

    gpa: std.mem.Allocator,
    io: std.Io,
    origin: []const u8,
    cache: []const u8,
    piece_size: u32,
    water: cull.Water = .{},
    stats: Stats = .{},
    /// Edge-triggered origin I/O outage flag shared by FUSE getattr/open/read/write,
    /// `originPread`/`originPwrite`, and `tickCluster` lease publish/refresh: logs
    /// failure (path + errno) and recovery once, and publishes `origin_down` (0/1)
    /// in `status.json`. Peer HTTP keeps its bounded per-request origin-stat warns,
    /// while origin pread/pwrite still raise this flag on post-stat EIO.
    origin_io_down: std.atomic.Value(bool) = .init(false),
    /// Journal-only edge-triggered flag for origin write refusals (ENOSPC, EDQUOT,
    /// EROFS, EACCES, EPERM): logs first failure (what/where/errno) and recovery
    /// once without raising `origin_down` or appearing in `status.json` (origin
    /// capacity/permissions state, not NFS outage or daemon liveness).
    origin_refused: std.atomic.Value(bool) = .init(false),
    /// Monotonic ordinal for manifest temp names (`publishManifest`), avoiding
    /// thread-id-based `.tmp.*` names that leak across crashes.
    manifest_seq: std.atomic.Value(u32) = .init(0),
    mu: std.Io.Mutex = .init,
    files: std.StringHashMapUnmanaged(*Cached) = .empty,
    /// Paths currently in out-of-lock disk maintenance (`punchDiskBatch`,
    /// `punchDiskUnclaimed`, `reapIdle` purge, `forget`, `distrust`), guarded by
    /// `mu` + `disk_ops_cond` so unrelated paths do not stall on fsync/punch/unlink.
    disk_ops: std.StringHashMapUnmanaged(void) = .empty,
    disk_ops_cond: std.Io.Condition = .init,
    /// Path-hash-sharded purge epochs bumped under `mu` after on-disk data/meta
    /// unlink or rewrite; detects same-path races in `getIdentified`,
    /// `getIdentifiedGuarded`, `applyWriteThrough`, `warmupCreated`, and `punchDiskBatch`.
    purge_epochs: [purge_epoch_shards]u64 = @splat(0),
    /// Fixed replay ledger under `mu` for `RENAME_EXCHANGE` (`renameOrigin`), keying
    /// the last 16 exchanges by names and inode pair to distinguish FUSE retries.
    exchange_ring: [16]ExchangeSlot = @splat(.{}),
    exchange_ring_next: usize = 0,
    /// Backoff (ms) after transient manifest-load failures (3 s default; field so
    /// tests shrink it). `expectedHash` checks against caller monotonic-ms so origin
    /// re-reads are rate-limited without sleeping in simulations.
    manifest_retry_ms: i64 = 3000,
    /// Lock-free atomic-bitmask pool of reusable `piece_size` hydration buffers
    /// (like `fuse_fs.State.read_bufs`), capped at 64 MiB (<=8 slots at 8 MiB, 4 at
    /// 16 MiB, 1 at 64 MiB; larger sizes use `gpa.alloc`) to avoid per-piece mmap churn.
    hydrate_taken: std.atomic.Value(u8) = .init(0),
    hydrate_bufs: [hydrate_pool_slots]?[]u8 = @splat(null),

    const hydrate_pool_slots: usize = 8;
    const hydrate_pool_max_bytes: usize = 64 * 1024 * 1024;

    pub const HydrateBuf = struct {
        store: *Store,
        slot: ?usize,
        bytes: []u8,

        pub fn release(self: HydrateBuf) void {
            const slot = self.slot orelse {
                self.store.gpa.free(self.bytes);
                return;
            };
            _ = self.store.hydrate_taken.fetchAnd(~(@as(u8, 1) << @intCast(slot)), .release);
        }
    };

    /// Claims a pooled `piece_size` buffer within the 64 MiB budget, else `gpa.alloc`.
    pub fn claimHydrateBuf(self: *Store) ?HydrateBuf {
        const ps: usize = self.piece_size;
        const max_slots: usize = if (ps == 0 or ps > hydrate_pool_max_bytes)
            0
        else
            @min(hydrate_pool_slots, hydrate_pool_max_bytes / ps);
        if (max_slots > 0) {
            const mask: u16 = (@as(u16, 1) << @intCast(max_slots)) - 1;
            var cur = self.hydrate_taken.load(.monotonic);
            while (true) {
                const free_bits: u16 = ~@as(u16, cur) & mask;
                if (free_bits == 0) break;
                const i: usize = @ctz(free_bits);
                const bit: u8 = @as(u8, 1) << @intCast(i);
                if (self.hydrate_taken.cmpxchgWeak(cur, cur | bit, .acq_rel, .monotonic)) |actual| {
                    cur = actual;
                    continue;
                }
                if (self.hydrate_bufs[i] == null) {
                    self.hydrate_bufs[i] = self.gpa.alloc(u8, ps) catch {
                        _ = self.hydrate_taken.fetchAnd(~bit, .release);
                        break;
                    };
                }
                return .{ .store = self, .slot = i, .bytes = self.hydrate_bufs[i].? };
            }
        }
        const heap = self.gpa.alloc(u8, ps) catch return null;
        return .{ .store = self, .slot = null, .bytes = heap };
    }

    pub const Cached = struct {
        rel: []u8,
        size: u64,
        mu: std.Io.Mutex = .init,
        /// Broadcast under `mu` when a `filling` claim clears or `dead` is set
        /// so `beginFill` waiters wake immediately.
        fill_cond: std.Io.Condition = .init,
        bits: piece.Bitfield,
        /// In-flight fill claims: piece index -> `writes` at `beginFill`;
        /// `completeFill` drops claims whose generation changed after a write-through.
        filling: std.AutoHashMapUnmanaged(u32, u64) = .empty,
        cache_fd: c_int = -1,
        last_access: std.atomic.Value(i64) = .init(0),
        /// Content RwLock (`content_mu` -> `file.mu`):
        /// - Exclusive (`lockContent`): `copyIntoCache`, `punchPiece`/`punchPieces`,
        ///   `healPieceIfGen`, size mutations (`reconcile`, `mf_truncate`, `cacheFillIdentified`);
        ///   sets `content_active = true` (`seq_cst`) for `beginXfer`.
        /// - Shared (`lockSharedUncancelable`): disjoint `completeFill` (leaves
        ///   `content_active` false so cold fills run parallel to warm reads/peer `/data`)
        ///   and `beginXfer`'s contended slow path.
        content_mu: std.Io.RwLock = .init,
        /// Set (`seq_cst`) while an exclusive mutator holds `content_mu`. Pairs with
        /// `beginXfer`'s `xfer.fetchAdd(1, .seq_cst)` + `content_active.load(.seq_cst)`
        /// for lock-free warm reads while racing mutators observe `xfer != 0` or force slow path.
        content_active: std.atomic.Value(bool) = .init(false),
        /// Local origin mutation count (write-through, distrust, truncate wipe);
        /// nonzero forces origin hydrations so stale peer bytes cannot win.
        writes: u64 = 0,
        /// Monotonic counter incremented under `file.mu` on every applied write-through
        /// (including identical-hash retries where `writes` stays unchanged), paired
        /// with `writes` in `WriteBase` to detect out-of-order concurrent writers.
        write_seq: u64 = 0,
        /// Monotonic counter incremented under `file.mu` when `healPieceIfGen` clears a
        /// corrupt piece; paired with `writes` in `VerifyExpect.hash` to prevent ABA
        /// eviction of a refilled piece without bumping `writes` (which disables peer fills).
        heal_gen: u64 = 0,
        /// Serializes manifest publish (snapshot -> write temp -> rename -> clear
        /// `manifest_dirty`) across concurrent `mf_release` closes.
        /// Lock order: `manifest_mu` -> `file.mu` (never held with `store.mu`/`content_mu`/`sidecar_mu`).
        manifest_mu: std.Io.Mutex = .init,
        /// Serializes out-of-`file.mu` sidecar writes (`persistSidecar`) and unlinks/purges
        /// (`forget`, `distrust`, `persistDiscardedWipe`) so `finishPiece` avoids VFS I/O under `file.mu`.
        /// Lock order: `store.mu` / `content_mu` -> `sidecar_mu` -> `file.mu`.
        sidecar_mu: std.Io.Mutex = .init,
        /// Bitfield/sidecar update gen under `file.mu`, paired with `saved_bits_gen` for coalescing.
        bits_gen: u64 = 0,
        saved_bits_gen: u64 = 0,
        /// Reference count (includes 1 held by `Store.files`). Acquired under `store.mu`
        /// (`get`/`lookupRef`), dropped by `releaseFile` or map removal (`forget`,
        /// `reapIdle`, `Store.deinit`); the `1 -> 0` drop destroys the entry.
        refs: std.atomic.Value(u32) = .init(0),
        /// Set under `file.mu` on map removal so remaining holders refuse cache opens/sidecar saves.
        dead: std.atomic.Value(bool) = .init(false),
        /// Active peer `/data` transfers (hydration + send) and in-flight cache reads
        /// (FUSE read bit-sample through pread, plus `readCache`). While nonzero,
        /// `punchPiece` refuses hole-punching and `copyIntoCache` refuses pwrite to
        /// avoid serving hole zeros or mixed bytes (recency stamping alone cannot protect
        /// stalls outlasting `recency_secs`).
        xfer: std.atomic.Value(u32) = .init(0),
        /// Trusted per-piece blake3 digests keyed by piece index (from origin manifests,
        /// origin fills, or local write-throughs). Peer fills verify before admit; serves
        /// verify cached bytes before streaming. Guarded by `file.mu`; cleared on size
        /// change, `forget`, and `distrust`, but preserved across `punchPiece` for verified refills.
        hashes: std.AutoHashMapUnmanaged(u32, [piece.digest_len]u8) = .empty,
        /// `file.size` at the last successful manifest load (`null` = not loaded for
        /// current size; mismatched `file_size` manifests are ignored). Guarded by `file.mu`.
        manifest_size: ?u64 = null,
        /// Monotonic-ms instant after which a failed manifest load may retry against
        /// caller `now_ms` (`expectedHash`), so transient misses (writer close lag,
        /// negative NFS cache, torn write) do not permanently disable peer fills. Guarded by `file.mu`.
        manifest_retry_at: i64 = 0,
        /// Singleflight flag for out-of-`file.mu` manifest loads so concurrent cold-file
        /// workers do not multiply `max_manifest_bytes` NFS reads. Winner loads; losers
        /// fall back to hash lookup/origin without waiting. Guarded by `file.mu`; cleared
        /// on every `tryLoadManifest` exit.
        manifest_loading: bool = false,
        /// True when trusted hashes changed (admit, write-through, size wipe) since last `mf_release` publish (`file.mu`).
        manifest_dirty: bool = false,
        /// Monotonic counter incremented under `file.mu` on every `manifest_dirty = true`
        /// update (including in-place digest swaps); checked by `publishManifest` before clearing dirty.
        manifest_gen: u64 = 0,
        /// Last observed origin identity (from origin-stat'd `get()` or sidecar trailer);
        /// a newer stamp or changed inode wipes cached marks like a size change.
        origin_id: OriginId = .{},
        /// Set when `truncateCacheFd` skipped `ftruncate(cache_fd, ...)` due to `xferBusy()`;
        /// cleared on a later `reconcile` (or `openCacheUnlocked` reopen) once transfers drain (`file.mu`).
        truncate_deferred: bool = false,
        /// Identity, size, and generations (`writes`/`write_seq`/`bits_gen`) of the last
        /// `applyTruncate` wipe, guarded by `file.mu`. A FUSE retry observing the same
        /// identity/size with unchanged generations is a no-op so refilled pieces survive.
        truncate_applied_id: OriginId = .{},
        truncate_applied_size: u64 = 0,
        truncate_applied_writes: u64 = 0,
        truncate_applied_write_seq: u64 = 0,
        truncate_applied_bits_gen: u64 = 0,
        truncate_applied: bool = false,
        /// Last `applyWriteThrough` span (offset, end, size, identity, data digest,
        /// resulting generations), guarded by `file.mu`. A FUSE write replay with
        /// identical bytes/size/identity and unchanged `writes`/`bits_gen` is a
        /// no-op, so twice matches once; intervening mutations move generations.
        write_applied_end: u64 = 0,
        write_applied_size: u64 = 0,
        write_applied_id: OriginId = .{},
        write_applied_digest: [piece.digest_len]u8 = @splat(0),
        write_applied_writes: u64 = 0,
        write_applied_bits_gen: u64 = 0,
        write_applied_seq: u64 = 0,
        write_applied: bool = false,
        /// Conservative negative-cache flag set by `punchPieces`/`punchPiece` when
        /// `bits.lastSet() == null` and `filling.count() == 0`; cleared under `file.mu`
        /// on any bit set (`finishPiece`, `copyIntoCacheLocked`). Lets `cullMemBatch`
        /// Phase 1 skip already-emptied entries (defaults `false` for unit-test visibility).
        cull_empty: std.atomic.Value(bool) = .init(false),

        /// Caller holds `file.mu`. Marks manifest dirty and bumps `manifest_gen` so an
        /// in-flight `publishManifest` cannot clear `manifest_dirty`.
        fn markManifestDirty(self: *Cached) void {
            self.manifest_dirty = true;
            self.manifest_gen += 1;
        }

        /// Updates monotonic `last_access` only when `now_sec` changes to avoid cache-line churn.
        pub fn touch(self: *Cached, now_sec: i64) void {
            if (self.last_access.load(.monotonic) != now_sec)
                self.last_access.store(now_sec, .monotonic);
        }

        /// Two-epoch bit-packed `xfer: atomic(u32)`:
        /// - bit 31: `active_epoch` (`0`/`1`) for new transfers
        /// - bits 30, 29: `drain0`, `drain1` (pre-invalidation transfers draining)
        /// - bits 14..27, 0..13: 14-bit active counts `count1`, `count0`
        /// Warm reads use wait-free `fetchAdd`/`fetchSub`; invalidations flip
        /// `active_epoch` to an undrained epoch so new readers cannot starve `invalPending()`.
        pub const xfer_active_bit: u32 = 1 << 31;
        pub const xfer_drain0_bit: u32 = 1 << 30;
        pub const xfer_drain1_bit: u32 = 1 << 29;
        pub const xfer_drains_mask: u32 = xfer_drain0_bit | xfer_drain1_bit;
        pub const xfer_count_shift1: u5 = 14;
        pub const xfer_count_mask: u32 = (@as(u32, 1) << 14) - 1;
        pub const xfer_counts_mask: u32 = xfer_count_mask | (xfer_count_mask << xfer_count_shift1);

        inline fn xferUnit(epoch: u1) u32 {
            return if (epoch == 0) 1 else (@as(u32, 1) << xfer_count_shift1);
        }

        inline fn xferDrainBit(epoch: u1) u32 {
            return if (epoch == 0) xfer_drain0_bit else xfer_drain1_bit;
        }

        inline fn xferCount(raw: u32, epoch: u1) u32 {
            return if (epoch == 0) (raw & xfer_count_mask) else ((raw >> xfer_count_shift1) & xfer_count_mask);
        }

        /// True while any FUSE read or peer `/data` send holds either epoch; pairs with
        /// `beginXferEpoch` (`seq_cst`) and `releaseXferEpoch` (`acq_rel`).
        pub fn xferBusy(self: *const Cached) bool {
            return (self.xfer.load(.seq_cst) & xfer_counts_mask) != 0;
        }

        /// True while pre-invalidation transfers drain in either epoch; `beginFill` and
        /// `completeFillMarked` defer `cache_fd` writes until draining epochs reach zero.
        pub fn invalPending(self: *const Cached) bool {
            return (self.xfer.load(.acquire) & xfer_drains_mask) != 0;
        }

        /// Marks active epoch(s) as draining and flips `active_epoch` to an undrained epoch;
        /// called under `file.mu` when clearing marks while transfers may read `cache_fd`.
        pub fn markInvalidatedUnderXfer(self: *Cached) void {
            var cur = self.xfer.load(.seq_cst);
            while (true) {
                const c0 = xferCount(cur, 0);
                const c1 = xferCount(cur, 1);
                if (c0 == 0 and c1 == 0) return;
                var next = cur;
                if (c0 != 0) next |= xfer_drain0_bit;
                if (c1 != 0) next |= xfer_drain1_bit;
                if ((next & xfer_drain0_bit) == 0) {
                    next &= ~xfer_active_bit;
                } else if ((next & xfer_drain1_bit) == 0) {
                    next |= xfer_active_bit;
                }
                if (next == cur) return;
                cur = self.xfer.cmpxchgWeak(cur, next, .seq_cst, .seq_cst) orelse return;
            }
        }

        /// Wait-free `fetchSub(unit, .acq_rel)` release; only the `1 -> 0` edge of a
        /// draining epoch CAS-clears its drain bit and routes new arrivals back to it.
        fn releaseXferEpoch(self: *Cached, epoch: u1) void {
            const unit = xferUnit(epoch);
            const prev = self.xfer.fetchSub(unit, .acq_rel);
            const prev_cnt = xferCount(prev, epoch);
            std.debug.assert(prev_cnt > 0);
            const dbit = xferDrainBit(epoch);
            if (prev_cnt == 1 and (prev & dbit) != 0) {
                const other_dbit = xferDrainBit(epoch ^ 1);
                var cur = self.xfer.load(.acquire);
                while ((cur & dbit) != 0 and xferCount(cur, epoch) == 0) {
                    var next = cur & ~dbit;
                    if ((next & other_dbit) != 0) {
                        if (epoch == 0) {
                            next &= ~xfer_active_bit;
                        } else {
                            next |= xfer_active_bit;
                        }
                    }
                    cur = self.xfer.cmpxchgWeak(cur, next, .acq_rel, .acquire) orelse break;
                }
            }
        }

        pub fn deinit(self: *Cached, gpa: std.mem.Allocator) void {
            if (self.cache_fd >= 0) sys.close(self.cache_fd);
            self.bits.deinit(gpa);
            self.filling.deinit(gpa);
            self.hashes.deinit(gpa);
            gpa.free(self.rel);
            gpa.destroy(self);
        }
    };

    /// Drops one ref (caller ref from `get`/`lookupRef` or map ref from `forget`/
    /// `reapIdle`/`deinit`); the `1 -> 0` drop destroys `file` (no access after `fetchSub`).
    pub fn releaseFile(self: *Store, file: *Cached) void {
        if (file.refs.fetchSub(1, .acq_rel) == 1) file.deinit(self.gpa);
    }

    pub fn init(gpa: std.mem.Allocator, io: std.Io, origin: []const u8, cache: []const u8, piece_size: u32) Store {
        return .{
            .gpa = gpa,
            .io = io,
            .origin = origin,
            .cache = cache,
            .piece_size = piece_size,
        };
    }

    /// True for origin-infrastructure outages (EIO, ESTALE, ETIMEDOUT), which drive the
    /// edge-triggered `origin_io_down` journal/recovery messages and `origin_down`.
    /// Path-level errnos (ENOENT, ELOOP, ENAMETOOLONG, etc.) stay in `reads_err`/`writes_err`
    /// only; refusals use `originRefused` (`origin_down` stays 0). `replyOriginStat` keeps
    /// its own 404/400/502 split (including ELOOP).
    pub fn originIoOutage(e: i32) bool {
        return e == c.EIO or e == c.ESTALE or e == c.ETIMEDOUT;
    }

    /// True for actionable origin refusals (ENOSPC, EDQUOT, EROFS, EACCES, EPERM),
    /// logged edge-triggered on `origin_refused`. Excludes routine workload errnos
    /// (ENOENT, EISDIR, ELOOP, ENAMETOOLONG).
    pub fn originRefused(e: i32) bool {
        return e == c.ENOSPC or e == c.EDQUOT or e == c.EROFS or e == c.EACCES or e == c.EPERM;
    }

    /// Logs the first origin failure per class (`originIoOutage` vs `originRefused`)
    /// with syscall `what`, `rel`, and errno; subsequent failures stay counted-only
    /// until `rc >= 0` clears both flags and logs class-specific recovery.
    pub fn noteOriginIo(self: *Store, rel: []const u8, rc: i32, what: []const u8) void {
        if (rc >= 0) {
            // Shared load avoids exclusive RMWs on `Store`'s hot cache line in steady state.
            if (self.origin_io_down.load(.monotonic) and self.origin_io_down.swap(false, .monotonic))
                std.log.info("origin recovered", .{});
            if (self.origin_refused.load(.monotonic) and self.origin_refused.swap(false, .monotonic))
                std.log.info("origin refusals recovered", .{});
            return;
        }
        const e: i32 = -rc;
        if (originIoOutage(e)) {
            if (!self.origin_io_down.swap(true, .monotonic))
                std.log.warn("origin {s} failed for {s} (errno {d})", .{ what, rel, e });
            return;
        }
        if (originRefused(e)) {
            if (!self.origin_refused.swap(true, .monotonic))
                std.log.warn("origin {s} refused for {s} (errno {d})", .{ what, rel, e });
        }
    }

    pub fn deinit(self: *Store) void {
        var it = self.files.iterator();
        while (it.next()) |e| {
            const f = e.value_ptr.*;
            // Map holds 1 ref; >1 means an undrained handler still holds `file`.
            // Leak it so a late `releaseFile` cannot free against a torn-down allocator.
            if (f.refs.load(.acquire) != 1) {
                std.log.warn("store shutdown: {s} still referenced; leaking entry", .{f.rel});
                continue;
            }
            if (f.refs.fetchSub(1, .acq_rel) == 1) f.deinit(self.gpa);
        }
        self.files.deinit(self.gpa);
        self.disk_ops.deinit(self.gpa);
        for (&self.exchange_ring) |*slot| {
            if (slot.used) {
                self.gpa.free(slot.a);
                self.gpa.free(slot.b);
                slot.used = false;
            }
        }
        for (&self.hydrate_bufs) |*slot| {
            if (slot.*) |b| {
                self.gpa.free(b);
                slot.* = null;
            }
        }
    }

    /// Waits while out-of-lock disk maintenance (`punchDiskBatch`, `reapIdle`,
    /// `forget`, `distrust`) owns `rel`. Caller holds `self.mu` on entry and exit.
    fn waitDiskOpLocked(self: *Store, rel: []const u8) void {
        while (self.disk_ops.contains(rel)) {
            self.disk_ops_cond.waitUncancelable(self.io, &self.mu);
        }
    }

    fn lockContent(self: *Store, file: *Cached) void {
        file.content_mu.lockUncancelable(self.io);
        file.content_active.store(true, .seq_cst);
    }

    fn unlockContent(self: *Store, file: *Cached) void {
        file.content_active.store(false, .release);
        file.content_mu.unlock(self.io);
    }

    pub fn originPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        // Empty `rel` names origin root ("/"); defense-in-depth `relOk` check blocks
        // traversal (`NameTooLong` matches `joinZ` and callers map it to ENAMETOOLONG).
        if (rel.len != 0 and !proto.relOk(rel)) return error.NameTooLong;
        return sys.joinZ(buf, self.origin, rel);
    }

    /// Joins `cache/<sub>/<rel>` (empty `rel` names `sub` itself).
    fn cacheSubPath(self: *const Store, buf: []u8, sub: []const u8, rel: []const u8) ![*:0]u8 {
        if (rel.len != 0 and !proto.relOk(rel)) return error.NameTooLong;
        var mid: [c.PATH_MAX]u8 = undefined;
        const d = try sys.joinZ(&mid, self.cache, sub);
        return sys.joinZ(buf, std.mem.span(d), rel);
    }

    pub fn cacheDataPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        return self.cacheSubPath(buf, "data", rel);
    }

    pub fn cacheMetaPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        var mid: [c.PATH_MAX]u8 = undefined;
        const n = try self.cacheSubPath(&mid, "meta", rel);
        return sys.appendExt(buf, n, ".pieces");
    }

    /// Piece size from `meta/<rel>.pieces`, or null if missing/unreadable/invalid
    /// (used by `modelfs verify` instead of `--piece`).
    pub fn sidecarPieceSize(self: *const Store, rel: []const u8) ?u32 {
        var buf: [c.PATH_MAX]u8 = undefined;
        const z = self.cacheMetaPath(&buf, rel) catch return null;
        const fd = sys.open(z, c.O_RDONLY | c.O_NOFOLLOW, 0);
        if (fd < 0) return null;
        defer sys.close(fd);
        var hdr: [8]u8 = undefined;
        if (sys.preadAll(fd, &hdr, 0) != 8) return null;
        return piece.sidecarPieceSize(&hdr);
    }

    fn cachePinPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        return self.cacheSubPath(buf, "pin", rel);
    }

    pub fn cacheStatusPath(cache: []const u8, buf: []u8) ![*:0]u8 {
        return sys.joinZ(buf, cache, status_file);
    }

    pub fn ensureLayout(self: *const Store) i32 {
        // Tighten cache root to 0700 so unprivileged local uids cannot search it or
        // race `status.json.tmp.<pid>` / `update.req` / `update.ack` with symlinks.
        // Fail closed when the root/subdirs cannot be created or tightened: silently
        // keeping a legacy 0755 root would report a hardened layout that is not.
        {
            var rbuf: [c.PATH_MAX]u8 = undefined;
            const rp = sys.joinZ(&rbuf, self.cache, "") catch return -c.ENAMETOOLONG;
            const mrc = sys.mkdirAll(std.mem.span(rp), cache_dir_mode);
            if (mrc != 0) return mrc;
            const trc = tightenCacheDir(rp);
            if (trc != 0) return trc;
        }
        var buf: [c.PATH_MAX]u8 = undefined;
        for ([_][]const u8{ "data", "meta", "pin" }) |sub| {
            const p = self.cacheSubPath(&buf, sub, "") catch return -c.ENAMETOOLONG;
            const rc = sys.mkdirAll(std.mem.span(p), cache_dir_mode);
            if (rc != 0) return rc;
            // `mkdirAll` leaves existing dir modes intact; tighten legacy 0755 dirs
            // via `O_DIRECTORY|O_NOFOLLOW` `fchmod` so planted symlinks cannot steer it.
            const trc = tightenCacheDir(p);
            if (trc != 0) return trc;
        }
        return 0;
    }

    /// `O_DIRECTORY|O_NOFOLLOW` `fchmod` to `cache_dir_mode`; returns `-errno` when the
    /// dir cannot be opened or tightened, so `ensureLayout` fails closed instead of
    /// reporting success over a looser (e.g. legacy `0755`) cache root.
    fn tightenCacheDir(path_z: [*:0]const u8) i32 {
        const fd = sys.open(path_z, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW, 0);
        if (fd < 0) return sys.negErrno();
        defer sys.close(fd);
        if (c.fchmod(fd, cache_dir_mode) != 0) return sys.negErrno();
        return 0;
    }

    /// `lstat` on shared origin so planted final symlinks surface as `S_IFLNK` and
    /// fail callers' `S_IFREG` checks; paired with `O_NOFOLLOW` opens in
    /// `originPread`/`originPwrite` to close the TOCTOU window.
    pub fn statOrigin(self: *Store, rel: []const u8, st: *c.struct_stat) i32 {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) {
            self.noteOriginIo(rel, irc, "stat");
            return irc;
        }
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const rc = sys.lstatPath(p, st);
        self.noteOriginIo(rel, rc, "stat");
        return rc;
    }

    /// True when `rel`'s live entry already reflects an empty `mf_create` for
    /// `origin_id` with no intervening write, refill, or reconcile, letting a FUSE
    /// create replay skip a second detach-and-distrust. Caller holds no lock.
    pub fn createReplayApplied(self: *Store, rel: []const u8, origin_id: OriginId) bool {
        if (!origin_id.known) return false;
        const file = self.lookupRef(rel) orelse return false;
        defer self.releaseFile(file);
        if (file.dead.load(.acquire)) return false;
        self.lockContent(file);
        defer self.unlockContent(file);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (file.dead.load(.acquire)) return false;
        return file.truncate_applied and
            file.truncate_applied_id.eql(origin_id) and
            file.truncate_applied_size == 0 and
            file.size == 0 and
            file.writes == file.truncate_applied_writes and
            file.write_seq == file.truncate_applied_write_seq and
            file.bits_gen == file.truncate_applied_bits_gen and
            file.origin_id.eql(origin_id);
    }

    pub fn pinExists(self: *const Store, rel: []const u8) bool {
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = self.cachePinPath(&buf, rel) catch return false;
        var st: c.struct_stat = undefined;
        return sys.lstatPath(p, &st) == 0;
    }

    /// Sorted list of rels under `cache/pin/` for `modelfs pins` and DR capture
    /// (`docs/recovery.md` section A). Mirrors `walkData` gates (`O_NOFOLLOW`, `lstat`,
    /// regular files, `relOk`, skip `.cluster`). Missing dir -> empty; OOM -> null.
    pub fn listPins(self: *const Store, gpa: std.mem.Allocator) ?[]const []u8 {
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |s| gpa.free(s);
            out.deinit(gpa);
        }
        var buf: [c.PATH_MAX]u8 = undefined;
        const root_z = self.cachePinPath(&buf, "") catch return null;
        self.walkPins(std.mem.span(root_z), "", &out, 0) catch return null;
        std.mem.sort([]u8, out.items, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);
        return out.toOwnedSlice(gpa) catch return null;
    }

    fn walkPins(self: *const Store, dir_path: []const u8, rel: []const u8, out: *std.ArrayList([]u8), depth: u32) !void {
        if (depth >= walk_max_depth) return;
        var z: [c.PATH_MAX]u8 = undefined;
        const dz = sys.toZ(&z, dir_path) catch return;
        const dir = sys.opendirNoFollow(dz) orelse return;
        defer sys.closedir(dir);
        while (sys.readdir(dir)) |ent| {
            const name = sys.dirName(ent);
            if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            if (!proto.relOk(name)) continue;
            var nrel_buf: [c.PATH_MAX]u8 = undefined;
            const nrel_z = if (rel.len == 0)
                sys.toZ(&nrel_buf, name) catch continue
            else
                sys.joinZ(&nrel_buf, rel, name) catch continue;
            const nrel = std.mem.span(nrel_z);
            if (!proto.relOk(nrel) or proto.relIsCluster(nrel)) continue;
            var child: [c.PATH_MAX]u8 = undefined;
            const cp = sys.joinZ(&child, dir_path, name) catch continue;
            var st: c.struct_stat = undefined;
            if (sys.lstatPath(cp, &st) != 0) continue;
            if ((st.st_mode & c.S_IFMT) == c.S_IFDIR) {
                try self.walkPins(std.mem.span(cp), nrel, out, depth + 1);
                continue;
            }
            if ((st.st_mode & c.S_IFMT) != c.S_IFREG) continue;
            try out.append(self.gpa, try self.gpa.dupe(u8, nrel));
        }
    }

    pub fn setPin(self: *const Store, rel: []const u8, on: bool) i32 {
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = self.cachePinPath(&buf, rel) catch return -c.ENAMETOOLONG;
        if (on) {
            const parent = sys.parentOf(std.mem.span(p));
            const mrc = sys.mkdirAll(parent, cache_dir_mode);
            if (mrc != 0) return mrc;
            return sys.writeFileOwnerOnly(p, "");
        }
        const rc = sys.unlink(p);
        if (rc == -c.ENOENT) return 0;
        return rc;
    }

    /// Unlinks `data`/`meta` (and `pin` if `include_pin`); `PATH_MAX` failures count as absent.
    fn unlinkArtifacts(self: *Store, rel: []const u8, include_pin: bool) void {
        var buf: [c.PATH_MAX]u8 = undefined;
        if (self.cacheDataPath(&buf, rel)) |cp| unlinkOrWarn(cp, "data", rel) else |_| {}
        if (self.cacheMetaPath(&buf, rel)) |mp| unlinkOrWarn(mp, "meta", rel) else |_| {}
        if (include_pin) {
            if (self.cachePinPath(&buf, rel)) |pp| unlinkOrWarn(pp, "pin", rel) else |_| {}
        }
    }

    fn purgeArtifacts(self: *Store, rel: []const u8) void {
        self.unlinkArtifacts(rel, true);
    }

    /// Unlinks `cache/data/<rel>` and `meta/<rel>.pieces` while keeping `cache/pin/<rel>`
    /// (used by `detachAndDistrust`). Note on cache-state drops (`forget`/`detachAndDistrust`):
    /// - Map removal, artifact unlink, and eviction serialize per-path so a concurrent
    ///   `get()` cannot resurrect stale bits on a same-size recreate.
    /// - Open `cache_fd` is deliberately NOT closed until `Cached.deinit`: closing while
    ///   ref holders are past `openCache()` risks fd-number reuse redirecting late I/O
    ///   onto an unrelated cached file, whereas unlinking `data/` isolates the fd on an
    ///   orphan inode where late I/O is harmless.
    fn unlinkDataAndMeta(self: *Store, rel: []const u8) void {
        self.unlinkArtifacts(rel, false);
    }

    /// Drop all cache state keyed to rel (data, meta, and pin).
    pub fn forget(self: *Store, rel: []const u8) void {
        self.detachInner(rel, true);
    }

    /// Detaches any live entry for `rel` (`dead = true`, bumps `purge_epoch`) and unlinks
    /// `data/` and `meta/` while preserving `pin/` (orphan-inode isolation without
    /// resurrecting a zombie map entry).
    pub fn detachAndDistrust(self: *Store, rel: []const u8) void {
        self.detachInner(rel, false);
    }

    const purge_epoch_shards: usize = 256;

    fn purgeBucket(rel: []const u8) usize {
        return @as(u8, @truncate(std.hash.Wyhash.hash(0, rel)));
    }

    fn purgeEpochLocked(self: *const Store, rel: []const u8) u64 {
        return self.purge_epochs[purgeBucket(rel)];
    }

    fn bumpPurgeEpochLocked(self: *Store, rel: []const u8) void {
        self.purge_epochs[purgeBucket(rel)] +%= 1;
    }

    /// Shared artifact sweep for `detachInner` (`forget` includes `pin/`; `detachAndDistrust` keeps it).
    fn detachArtifacts(self: *Store, rel: []const u8, purge_all: bool) void {
        if (purge_all) {
            self.purgeArtifacts(rel);
        } else {
            self.unlinkDataAndMeta(rel);
        }
    }

    fn detachInner(self: *Store, rel: []const u8, purge_all: bool) void {
        var detached: ?*Cached = null;
        var owned_disk_op = false;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.waitDiskOpLocked(rel);
            if (self.files.fetchRemove(rel)) |kv| detached = kv.value;
            // Claim `disk_ops` so `file.mu` and unlinks run outside `store.mu`;
            // fall back inline under `store.mu` on OOM so invalidation is never dropped.
            if (self.disk_ops.put(self.gpa, rel, {})) |_| {
                owned_disk_op = true;
            } else |_| {
                if (detached) |file| {
                    file.sidecar_mu.lockUncancelable(self.io);
                    defer file.sidecar_mu.unlock(self.io);
                    file.mu.lockUncancelable(self.io);
                    @memset(file.bits.bytes, 0);
                    file.bits_gen += 1;
                    file.saved_bits_gen = file.bits_gen;
                    file.dead.store(true, .release);
                    file.fill_cond.broadcast(self.io);
                    self.detachArtifacts(rel, purge_all);
                    file.mu.unlock(self.io);
                } else {
                    self.detachArtifacts(rel, purge_all);
                }
                self.bumpPurgeEpochLocked(rel);
            }
        }
        if (owned_disk_op) {
            if (detached) |file| {
                // Hold `sidecar_mu` across `dead` stamp and unlink so concurrent
                // `persistSidecar` finishes before unlink or sees `dead == true`.
                file.sidecar_mu.lockUncancelable(self.io);
                defer file.sidecar_mu.unlock(self.io);
                file.mu.lockUncancelable(self.io);
                @memset(file.bits.bytes, 0);
                file.bits_gen += 1;
                file.saved_bits_gen = file.bits_gen;
                file.dead.store(true, .release);
                file.fill_cond.broadcast(self.io);
                file.mu.unlock(self.io);
                self.detachArtifacts(rel, purge_all);
            } else {
                self.detachArtifacts(rel, purge_all);
            }
            self.mu.lockUncancelable(self.io);
            _ = self.disk_ops.remove(rel);
            // Invalidate any get() builder whose sidecar read raced this purge.
            self.bumpPurgeEpochLocked(rel);
            self.disk_ops_cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }
        // Drop map ref outside `store.mu`; destroys entry if last ref.
        if (detached) |file| self.releaseFile(file);
    }

    /// Drops trust in cached bytes for `rel` when post-write size is unknown: unlinks
    /// the sidecar and clears live marks while keeping data/pins intact (unmarked
    /// pieces refill on demand). Uses `disk_ops` so unlinks/`file.mu` run outside `store.mu`.
    pub fn distrust(self: *Store, rel: []const u8) void {
        var mbuf: [c.PATH_MAX]u8 = undefined;
        // Even if the sidecar path exceeds PATH_MAX, still drop live marks below.
        const mp: ?[*:0]u8 = self.cacheMetaPath(&mbuf, rel) catch blk: {
            std.log.warn("cannot name piece sidecar for {s}; dropping live cache marks", .{rel});
            break :blk null;
        };
        var pinned: ?*Cached = null;
        var owned_disk_op = false;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.waitDiskOpLocked(rel);
            const f = self.files.get(rel);
            if (self.disk_ops.put(self.gpa, rel, {})) |_| {
                if (f) |file| {
                    _ = file.refs.fetchAdd(1, .monotonic);
                    pinned = file;
                }
                owned_disk_op = true;
            } else |_| {
                if (f) |file| file.sidecar_mu.lockUncancelable(self.io);
                defer if (f) |file| file.sidecar_mu.unlock(self.io);
                if (f) |file| file.mu.lockUncancelable(self.io);
                defer if (f) |file| file.mu.unlock(self.io);
                if (mp) |p| unlinkOrWarn(p, "meta", rel);
                self.bumpPurgeEpochLocked(rel);
                if (f) |file| {
                    @memset(file.bits.bytes, 0);
                    file.markInvalidatedUnderXfer();
                    file.writes += 1;
                    file.bits_gen += 1;
                    file.saved_bits_gen = file.bits_gen;
                    self.clearHashes(file);
                }
            }
        }
        if (owned_disk_op) {
            {
                // Lock order outside `self.mu`: exclusive `content_mu` -> `sidecar_mu` -> `file.mu`
                // so concurrent `copyIntoCacheLocked`/`persistSidecar` cannot resurrect stale state.
                if (pinned) |file| self.lockContent(file);
                defer if (pinned) |file| self.unlockContent(file);
                if (pinned) |file| file.sidecar_mu.lockUncancelable(self.io);
                defer if (pinned) |file| file.sidecar_mu.unlock(self.io);
                if (pinned) |file| file.mu.lockUncancelable(self.io);
                defer if (pinned) |file| file.mu.unlock(self.io);
                if (mp) |p| unlinkOrWarn(p, "meta", rel);
                if (pinned) |file| {
                    @memset(file.bits.bytes, 0);
                    file.markInvalidatedUnderXfer();
                    file.writes += 1;
                    file.bits_gen += 1;
                    file.saved_bits_gen = file.bits_gen;
                    // Drop pre-write digests so stale expectations do not reject current origin bytes.
                    self.clearHashes(file);
                }
            }
            self.mu.lockUncancelable(self.io);
            _ = self.disk_ops.remove(rel);
            self.bumpPurgeEpochLocked(rel);
            self.disk_ops_cond.broadcast(self.io);
            self.mu.unlock(self.io);
            if (pinned) |file| self.releaseFile(file);
        }
    }

    /// Sidecar load result; `bits` is always sized for caller geometry. `discarded`
    /// is true when a present sidecar was unusable (mismatch/corrupt/unreadable), so
    /// caller must persist the empty field; missing sidecar (ENOENT) is not discarded.
    const LoadedBits = struct {
        bits: piece.Bitfield,
        discarded: bool,
        id: OriginId = .{},
    };

    fn emptyBits(self: *Store, file_size: u64, discarded: bool) !LoadedBits {
        return .{
            .bits = try piece.Bitfield.init(self.gpa, piece.count(file_size, self.piece_size)),
            .discarded = discarded,
            .id = .{},
        };
    }

    fn loadBits(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId) !LoadedBits {
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = try self.cacheMetaPath(&buf, rel);
        var open_errno: i32 = 0;
        const blob = sys.readFileAllocNoFollowOpenErrno(self.gpa, p, 8 * 1024 * 1024, &open_errno, null) catch |err| switch (err) {
            // Missing sidecar is every file's first touch: start empty.
            error.OpenFailed => {
                if (open_errno != c.ENOENT)
                    std.log.warn("cannot read piece sidecar for {s} (errno {d}); treating cache as empty", .{ rel, open_errno });
                // Non-ENOENT = present but unreadable; persist empty field to prevent old-size decode.
                return self.emptyBits(file_size, open_errno != c.ENOENT);
            },
            // Propagate OOM (callers map to EIO/500, matching `beginFill` claim OOM).
            error.OutOfMemory => return error.OutOfMemory,
            // Log unreadable/oversized sidecar so failing `meta/` is visible, then start empty.
            else => {
                std.log.warn("cannot read piece sidecar for {s}: {t}; treating cache as empty", .{ rel, err });
                return self.emptyBits(file_size, true);
            },
        };
        defer self.gpa.free(blob);
        // Truncated/corrupt sidecar degrades to empty cache and logs a warning
        // so cache cold-starts are visible rather than poisoning reads.
        const bits = piece.Bitfield.decode(self.gpa, blob, self.piece_size, file_size) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.BadBitfield => {
                std.log.warn("corrupt piece sidecar for {s}; treating cache as empty", .{rel});
                return self.emptyBits(file_size, true);
            },
        };
        // `decode()` returns empty bits on geometry mismatch; mark `discarded` so caller persists it.
        const stale = blob.len >= 16 and std.mem.eql(u8, blob[0..4], piece.magic) and
            (std.mem.readInt(u32, blob[4..8], .little) != self.piece_size or
                std.mem.readInt(u64, blob[8..16], .little) != file_size);
        if (stale) return .{ .bits = bits, .discarded = true, .id = .{} };
        // Optional v1 (24B) or v2 (40B) identity trailer after bit bytes.
        var id = OriginId{};
        const trailer_off = 16 + bits.bytes.len;
        if (blob.len >= trailer_off + OriginId.encoded_len_v1) {
            // Exact length guaranteed: `Bitfield.decode` rejects invalid trailer sizes.
            id = OriginId.readSized(blob[trailer_off..]);
            if (OriginId.contentChanged(id, origin_id)) {
                @memset(bits.bytes, 0);
                return .{ .bits = bits, .discarded = true, .id = id };
            }
        }
        return .{ .bits = bits, .discarded = false, .id = id };
    }

    /// Persists empty bits after a discarded sidecar load (caller must not hold
    /// `file.mu`); skips if a racing `forget` already stamped `dead`.
    fn persistDiscardedWipe(self: *Store, file: *Cached) void {
        file.sidecar_mu.lockUncancelable(self.io);
        defer file.sidecar_mu.unlock(self.io);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (file.dead.load(.acquire)) return;
        _ = self.saveBits(file, false);
    }

    /// Writes `data` at `path_z`, calling `mkdirAll` only on ENOENT so steady-state
    /// fills/write-throughs pay zero `mkdir` syscalls; parent creation errors surface on retry.
    fn writeFileMakingParent(path_z: [*:0]const u8, data: []const u8, durable: bool) i32 {
        const w = if (durable)
            sys.writeFileOwnerOnlyDurable(path_z, data)
        else
            sys.writeFileOwnerOnly(path_z, data);
        if (w != -c.ENOENT) return w;
        const mrc = sys.mkdirAll(sys.parentOf(std.mem.span(path_z)), cache_dir_mode);
        // Surface the parent-create errno instead of masking it behind the retry's
        // ENOENT; callers log `-w` as the failure cause.
        if (mrc != 0) return mrc;
        return if (durable)
            sys.writeFileOwnerOnlyDurable(path_z, data)
        else
            sys.writeFileOwnerOnly(path_z, data);
    }

    /// Persists `file.bits` under `file.mu`; returns false on encode/write failure
    /// (callers gating destructive disk work must abort). `durable` fsyncs the sidecar
    /// before return (required by `punchPiece` so cleared bits hit disk before holes);
    /// fill saves stay best-effort.
    pub fn saveBits(self: *Store, file: *Cached, durable: bool) bool {
        // Forgotten entries never recreate sidecars (`file.mu` serializes with `forget`'s `dead` stamp).
        if (file.dead.load(.acquire)) return false;
        // Stack buffer covers files up to 1 TiB at 8 MiB pieces (16 KiB bits), avoiding per-fill heap allocs.
        const id_extra: usize = if (file.origin_id.known) OriginId.encoded_len else 0;
        const need = file.bits.encodedLen() + id_extra;
        var stack: [16 * 1024]u8 = undefined;
        var heap: []u8 = &.{};
        defer if (heap.len != 0) self.gpa.free(heap);
        const buf: []u8 = if (need <= stack.len) stack[0..need] else blk: {
            const h = self.gpa.alloc(u8, need) catch {
                std.log.warn("bitfield encode failed for {s}; cache state resets on restart", .{file.rel});
                return false;
            };
            heap = h;
            break :blk h;
        };
        const bits_blob = file.bits.encodeTo(self.piece_size, file.size, buf) catch {
            std.log.warn("bitfield encode failed for {s}; cache state resets on restart", .{file.rel});
            return false;
        };
        const blob: []const u8 = if (!file.origin_id.known) bits_blob else file.origin_id.appendTo(buf, bits_blob);
        var path_buf: [c.PATH_MAX]u8 = undefined;
        const p = self.cacheMetaPath(&path_buf, file.rel) catch {
            std.log.warn("bitfield save failed for {s}; cache path does not fit; cache state resets on restart", .{file.rel});
            return false;
        };
        const w = writeFileMakingParent(p, blob, durable);
        if (w != 0) {
            std.log.warn("bitfield save failed for {s} (errno {d}); cache state resets on restart", .{ file.rel, -w });
            return false;
        }
        file.bits_gen += 1;
        file.saved_bits_gen = file.bits_gen;
        return true;
    }

    /// Persists sidecar outside `file.mu` under `file.sidecar_mu` with group-commit
    /// coalescing: skips if `saved_bits_gen >= target_gen`, else snapshots under brief
    /// `file.mu`, runs VFS I/O unlocked, and advances `saved_bits_gen`. Caller must NOT hold `file.mu`.
    fn persistSidecar(self: *Store, file: *Cached, target_gen: u64) void {
        file.sidecar_mu.lockUncancelable(self.io);
        defer file.sidecar_mu.unlock(self.io);

        var stack: [16 * 1024]u8 = undefined;
        var heap: []u8 = &.{};
        defer if (heap.len != 0) self.gpa.free(heap);

        var cur_gen: u64 = 0;
        var blob_len: usize = 0;
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            if (file.dead.load(.acquire)) return;
            if (file.saved_bits_gen >= target_gen) return;
            cur_gen = file.bits_gen;
            const id_extra: usize = if (file.origin_id.known) OriginId.encoded_len else 0;
            const need = file.bits.encodedLen() + id_extra;
            const buf: []u8 = if (need <= stack.len) stack[0..need] else blk: {
                const h = self.gpa.alloc(u8, need) catch {
                    std.log.warn("bitfield encode failed for {s}; cache state resets on restart", .{file.rel});
                    return;
                };
                heap = h;
                break :blk h;
            };
            const bits_blob = file.bits.encodeTo(self.piece_size, file.size, buf) catch {
                std.log.warn("bitfield encode failed for {s}; cache state resets on restart", .{file.rel});
                return;
            };
            blob_len = if (file.origin_id.known) file.origin_id.appendTo(buf, bits_blob).len else bits_blob.len;
        }

        const blob: []const u8 = if (heap.len != 0) heap[0..blob_len] else stack[0..blob_len];
        var path_buf: [c.PATH_MAX]u8 = undefined;
        const p = self.cacheMetaPath(&path_buf, file.rel) catch {
            std.log.warn("bitfield save failed for {s}; cache path does not fit; cache state resets on restart", .{file.rel});
            return;
        };
        const w = writeFileMakingParent(p, blob, false);
        if (w != 0) {
            std.log.warn("bitfield save failed for {s} (errno {d}); cache state resets on restart", .{ file.rel, -w });
            return;
        }
        file.mu.lockUncancelable(self.io);
        if (cur_gen > file.saved_bits_gen) file.saved_bits_gen = cur_gen;
        file.mu.unlock(self.io);
    }

    /// Reconciles a live entry against freshly observed origin `file_size` and
    /// `origin_id`. Size mismatch or same-size rewrite (different ino or newer mtime/ctime)
    /// wipes bits, clears hashes, truncates `cache_fd`, and persists the wipe best-effort
    /// (preventing crash reload of stale marks at the old size). Unknown `origin_id` is
    /// adopted without wiping; passing `OriginId{}` keeps size-only behavior. While
    /// `xferBusy()`, wipes in place and defers resize/ftruncate to the next idle reconcile.
    /// Caller must NOT hold `store.mu` (locks `content_mu` -> `file.mu`).
    pub const GuardedEntry = union(enum) {
        entry: *Cached,
        raced,
    };

    fn guardRaced(f: *const Cached, guard: ?WriteBase) bool {
        const g = guard orelse return false;
        return f.dead.load(.acquire) or f.writes != g.writes or f.write_seq != g.write_seq;
    }

    fn reconcile(self: *Store, f: *Cached, file_size: u64, origin_id: OriginId) !*Cached {
        return switch (try self.reconcileInner(f, null, file_size, origin_id)) {
            .entry => |e| e,
            .raced => unreachable,
        };
    }

    fn reconcileInner(self: *Store, f: *Cached, guard: ?WriteBase, file_size: u64, origin_id: OriginId) !GuardedEntry {
        // Check size/identity under `file.mu` to avoid skipping a truncate wipe or
        // letting two getters wipe a fill that landed between them.
        const want_bits = piece.count(file_size, self.piece_size);
        f.mu.lockUncancelable(self.io);
        if (guardRaced(f, guard)) {
            f.mu.unlock(self.io);
            return .raced;
        }
        if (OriginId.strictlyOlderSameIno(f.origin_id, origin_id)) {
            f.mu.unlock(self.io);
            return .{ .entry = f };
        }
        const size_chg = f.size != file_size;
        const content_chg = OriginId.contentChanged(f.origin_id, origin_id);
        const need_heal = (f.bits.nbits != want_bits or f.truncate_deferred) and !f.xferBusy();
        if (!size_chg and !content_chg and !need_heal) {
            const need_adopt = origin_id.known and !f.origin_id.known;
            f.mu.unlock(self.io);
            if (!need_adopt) return .{ .entry = f };
            // Re-validate under `sidecar_mu -> file.mu`; if a concurrent update
            // conflicted or left a healable deferred resize/truncate, fall through to `lockContent`.
            f.sidecar_mu.lockUncancelable(self.io);
            f.mu.lockUncancelable(self.io);
            if (guardRaced(f, guard)) {
                f.mu.unlock(self.io);
                f.sidecar_mu.unlock(self.io);
                return .raced;
            }
            if (OriginId.strictlyOlderSameIno(f.origin_id, origin_id)) {
                f.mu.unlock(self.io);
                f.sidecar_mu.unlock(self.io);
                return .{ .entry = f };
            }
            if (f.size == file_size and !OriginId.contentChanged(f.origin_id, origin_id) and
                ((f.bits.nbits == want_bits and !f.truncate_deferred) or f.xferBusy()))
            {
                self.adoptOriginIdLocked(f, origin_id);
                f.mu.unlock(self.io);
                f.sidecar_mu.unlock(self.io);
                return .{ .entry = f };
            }
            f.mu.unlock(self.io);
            f.sidecar_mu.unlock(self.io);
        } else {
            f.mu.unlock(self.io);
        }
        var nb = try piece.Bitfield.init(self.gpa, want_bits);
        // Lock order `content_mu -> file.mu` (matching `copyIntoCache`/`completeFill`/`punchPiece`):
        // serializes `ftruncate` against concurrent pwrites and holds `cache_fd` valid across use.
        self.lockContent(f);
        defer self.unlockContent(f);
        f.mu.lockUncancelable(self.io);
        if (guardRaced(f, guard)) {
            f.mu.unlock(self.io);
            nb.deinit(self.gpa);
            return .raced;
        }
        if (OriginId.strictlyOlderSameIno(f.origin_id, origin_id)) {
            f.mu.unlock(self.io);
            nb.deinit(self.gpa);
            return .{ .entry = f };
        }
        const size_chg2 = f.size != file_size;
        const content_chg2 = OriginId.contentChanged(f.origin_id, origin_id);
        if (!size_chg2 and !content_chg2) {
            // Heal deferred bitfield resize or `ftruncate` once `xferBusy()` clears,
            // preserving valid marks below `min(old, new)` without allocating under locks.
            var ob: ?piece.Bitfield = null;
            var nb_used = false;
            if (!f.xferBusy()) {
                var healed_bits = false;
                if (f.bits.nbits != want_bits) {
                    const keep_bits = @min(f.bits.nbits, want_bits);
                    // Copy whole bytes verbatim; mask the partial tail byte to `rem_bits_count`.
                    const full_bytes = @divFloor(@as(usize, keep_bits), 8);
                    if (full_bytes > 0) @memcpy(nb.bytes[0..full_bytes], f.bits.bytes[0..full_bytes]);
                    const rem_bits_count: u3 = @intCast(keep_bits -| @as(u32, @intCast(full_bytes * 8)));
                    if (rem_bits_count != 0) nb.bytes[full_bytes] = f.bits.bytes[full_bytes] & ((@as(u8, 1) << rem_bits_count) - 1);
                    ob = f.bits;
                    f.bits = nb;
                    nb_used = true;
                    healed_bits = true;
                }
                if (healed_bits or f.truncate_deferred) truncateCacheFd(f, file_size);
                const adopted = origin_id.known and !f.origin_id.known;
                if (adopted) f.origin_id = origin_id;
                if (healed_bits or (adopted and f.bits.lastSet() != null)) _ = self.saveBits(f, false);
            } else {
                self.adoptOriginIdLocked(f, origin_id);
            }
            f.mu.unlock(self.io);
            if (ob) |*old| old.deinit(self.gpa);
            if (!nb_used) nb.deinit(self.gpa);
            return .{ .entry = f };
        }
        var ob: ?piece.Bitfield = null;
        if (f.xferBusy()) {
            // Wipe in place while `xferBusy()` so active readers' `f.bits.bytes` slice
            // stays live; next idle reconcile resizes the bitfield (until then, bits only
            // under-report or read zero, both triggering refills).
            @memset(f.bits.bytes, 0);
            f.markInvalidatedUnderXfer();
            nb.deinit(self.gpa);
        } else {
            ob = f.bits;
            f.bits = nb;
        }
        f.size = file_size;
        f.writes += 1;
        // Clear pre-resize/pre-rewrite digests.
        self.clearHashes(f);
        if (origin_id.known) f.origin_id = origin_id;
        truncateCacheFd(f, file_size);
        // Persist reset best-effort (like `mf_truncate`) so invalidation survives crashes.
        _ = self.saveBits(f, false);
        f.mu.unlock(self.io);
        if (ob) |*old| old.deinit(self.gpa);
        return .{ .entry = f };
    }

    /// Records `origin_id` under `file.mu` when unknown; saves only if marks exist (avoids empty sidecars).
    fn adoptOriginIdLocked(self: *Store, f: *Cached, origin_id: OriginId) void {
        if (!origin_id.known or f.origin_id.known) return;
        f.origin_id = origin_id;
        if (f.bits.lastSet() != null) _ = self.saveBits(f, false);
    }

    /// Takes a ref on a `store.mu` map hit, unlocks `store.mu`, and reconciles
    /// (releasing the ref on error).
    fn refHitUnlocking(self: *Store, hit: *Cached, file_size: u64, origin_id: OriginId) !*Cached {
        _ = hit.refs.fetchAdd(1, .monotonic);
        self.mu.unlock(self.io);
        return self.reconcile(hit, file_size, origin_id) catch |err| {
            self.releaseFile(hit);
            return err;
        };
    }

    /// Returns a referenced entry (caller must `releaseFile`). Refs are taken under
    /// `store.mu` to race-guard eviction; new entries stamp caller's monotonic `now_sec`
    /// so recency logic stays deterministic without wall-clock reads.
    pub fn get(self: *Store, rel: []const u8, file_size: u64, now_sec: i64) !*Cached {
        return self.getIdentified(rel, file_size, OriginId{}, now_sec);
    }

    /// Like `get()`, with origin identity so same-size rewrites wipe marks like size changes.
    pub fn getIdentified(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId, now_sec: i64) !*Cached {
        return switch (try self.getIdentifiedInner(rel, file_size, origin_id, now_sec, null, false)) {
            .entry => |f| f,
            .raced_purge, .raced_live => unreachable,
        };
    }

    /// Like `getIdentified`, guarded by a pre-`statOrigin` `WriteBase` so concurrent
    /// writes/truncates/unlinks/renames cannot roll back size/identity or resurrect
    /// zombies; returns `.raced` to trigger caller re-stat.
    pub fn getIdentifiedGuarded(
        self: *Store,
        base: WriteBase,
        rel: []const u8,
        file_size: u64,
        origin_id: OriginId,
        now_sec: i64,
    ) !GuardedEntry {
        if (base.file) |bf| {
            return switch (try self.reconcileInner(bf, base, file_size, origin_id)) {
                .entry => |f| {
                    // Take an independent ref for the returned handle (`base.file` stays owned by caller).
                    _ = f.refs.fetchAdd(1, .monotonic);
                    return .{ .entry = f };
                },
                .raced => .raced,
            };
        }
        return switch (try self.getIdentifiedInner(rel, file_size, origin_id, now_sec, base.epoch, false)) {
            .entry => |f| .{ .entry = f },
            .raced_purge, .raced_live => .raced,
        };
    }

    /// Read-only loader for out-of-process tools (`cmdVerify`): decodes sidecar and
    /// adopts `origin_id` in memory only, never writing sidecars over a live daemon.
    pub fn getIdentifiedReadOnly(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId, now_sec: i64) !*Cached {
        return switch (try self.getIdentifiedInner(rel, file_size, origin_id, now_sec, null, true)) {
            .entry => |f| f,
            .raced_purge, .raced_live => unreachable,
        };
    }

    const EpochInsert = union(enum) {
        entry: *Cached,
        raced_purge,
        raced_live,
    };

    /// Max discarded builds in `getIdentifiedInner` before returning `error.Contended`
    /// (livelock bound under purge storms, not a tuning knob; intentionally far above
    /// `raced_attempts_max` because bare `get()` under forget storms retries legitimately).
    const rebuilds_max: u32 = 100000;

    /// Guarded-lookup retry budget (1 try + 3 re-stats) shared by all five
    /// `getIdentifiedGuarded` loops in `fuse_fs.zig`/`peer.zig` before fallback
    /// (cache-less open, origin-bypass read, peer 500).
    pub const raced_attempts_max: u32 = 4;

    fn getIdentifiedInner(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId, now_sec: i64, want_epoch: ?u64, read_only: bool) !EpochInsert {
        // Probe map first (zero disk I/O under `store.mu` on warm hits). On miss,
        // read/decode sidecar unlocked, then re-check `disk_ops` and `purge_epoch`
        // under `store.mu`: discard and retry if another builder won or a concurrent
        // forget/reap/disk-punch bumped `purge_epoch` (bounded by `rebuilds_max` -> `error.Contended`).
        var rebuilds: u32 = 0;
        while (true) {
            self.mu.lockUncancelable(self.io);
            self.waitDiskOpLocked(rel);
            if (want_epoch) |we| {
                if (self.purgeEpochLocked(rel) != we) {
                    self.mu.unlock(self.io);
                    return .raced_purge;
                }
                if (self.files.get(rel) != null) {
                    self.mu.unlock(self.io);
                    return .raced_live;
                }
            } else if (self.files.get(rel)) |hit| {
                if (read_only) {
                    _ = hit.refs.fetchAdd(1, .monotonic);
                    self.mu.unlock(self.io);
                    return .{ .entry = hit };
                }
                return .{ .entry = try self.refHitUnlocking(hit, file_size, origin_id) };
            }
            const epoch0 = self.purgeEpochLocked(rel);
            self.mu.unlock(self.io);

            // Scoped build so `errdefer`s fire only before `f` owns all fields (avoids double-free).
            var discarded = false;
            var adopted_marks = false;
            const f = blk: {
                const raw = try self.gpa.create(Cached);
                errdefer self.gpa.destroy(raw);
                const rel_own = try self.gpa.dupe(u8, rel);
                errdefer self.gpa.free(rel_own);
                const loaded = try self.loadBits(rel, file_size, origin_id);
                errdefer loaded.bits.deinit(self.gpa);
                discarded = loaded.discarded;
                adopted_marks = want_epoch != null and !read_only and !loaded.discarded and
                    !loaded.id.known and origin_id.known and loaded.bits.lastSet() != null;
                const init_origin_id = if ((want_epoch != null or read_only) and (loaded.discarded or !loaded.id.known))
                    origin_id
                else
                    loaded.id;
                raw.* = .{
                    .rel = rel_own,
                    .size = file_size,
                    .bits = loaded.bits,
                    .last_access = .init(now_sec),
                    .origin_id = init_origin_id,
                };
                break :blk raw;
            };

            // Count only post-construction rebuilds (fast map hits never pay).
            rebuilds += 1;
            if (rebuilds > rebuilds_max) {
                f.deinit(self.gpa);
                return error.Contended;
            }
            self.mu.lockUncancelable(self.io);
            if (self.disk_ops.contains(rel)) {
                self.waitDiskOpLocked(rel);
                self.mu.unlock(self.io);
                f.deinit(self.gpa);
                continue;
            }
            if (want_epoch) |we| {
                if (self.purgeEpochLocked(rel) != we) {
                    self.mu.unlock(self.io);
                    f.deinit(self.gpa);
                    return .raced_purge;
                }
                if (self.files.get(rel) != null) {
                    self.mu.unlock(self.io);
                    f.deinit(self.gpa);
                    return .raced_live;
                }
            } else {
                if (self.files.get(rel)) |winner| {
                    defer f.deinit(self.gpa);
                    if (read_only) {
                        _ = winner.refs.fetchAdd(1, .monotonic);
                        self.mu.unlock(self.io);
                        return .{ .entry = winner };
                    }
                    return .{ .entry = try self.refHitUnlocking(winner, file_size, origin_id) };
                }
                if (self.purgeEpochLocked(rel) != epoch0) {
                    self.mu.unlock(self.io);
                    f.deinit(self.gpa);
                    continue;
                }
            }
            self.files.put(self.gpa, f.rel, f) catch |err| {
                self.mu.unlock(self.io);
                f.deinit(self.gpa);
                return err;
            };
            // 2 refs on insert: 1 for `self.files` (forget/reap/deinit) + 1 for caller.
            f.refs.store(2, .release);
            self.mu.unlock(self.io);
            if (read_only) return .{ .entry = f };
            // Persist discarded-sidecar wipes (so crash recovery cannot reload stale
            // marks) and newly adopted `OriginId` trailers on marked legacy sidecars
            // under epoch-guarded inserts (first-touch empty files write nothing).
            if (discarded or adopted_marks) self.persistDiscardedWipe(f);
            // Epoch-guarded inserts (`want_epoch != null`) already match `(file_size, origin_id)`;
            // calling `reconcile` unlocked could roll back a concurrent `mf_write`/`mf_truncate`.
            if (want_epoch != null) return .{ .entry = f };
            const reconciled = self.reconcile(f, file_size, origin_id) catch |err| {
                self.releaseFile(f);
                return err;
            };
            return .{ .entry = reconciled };
        }
    }

    /// Referenced lookup without creating or reconciling an entry.
    pub fn lookupRef(self: *Store, rel: []const u8) ?*Cached {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const f = self.files.get(rel) orelse return null;
        _ = f.refs.fetchAdd(1, .monotonic);
        return f;
    }

    /// Closes fds on unreferenced entries idle >= `min_idle_secs` (unpinned, no active
    /// fills/transfers) and evicts fully empty ones (purging their empty artifacts).
    /// Entries with cached pieces stay in `files` until unlinked or culled (`cull.zig`).
    pub fn reapIdle(self: *Store, now_sec: i64, min_idle_secs: i64) void {
        var cands: std.ArrayList(*Cached) = .empty;
        defer cands.deinit(self.gpa);

        // Phase 1 (memory-only under `store.mu`): pin idle unreferenced entries so
        // `pinExists` stats and bitfield scans run outside `store.mu`.
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            var it = self.files.iterator();
            while (it.next()) |e| {
                const f = e.value_ptr.*;
                // refs == 1 means only `self.files` holds the entry (no active callers).
                if (f.refs.load(.acquire) != 1) continue;
                if (now_sec -| f.last_access.load(.monotonic) < min_idle_secs) continue;
                _ = f.refs.fetchAdd(1, .monotonic);
                cands.append(self.gpa, f) catch {
                    // On OOM, drop all pins and skip this round rather than reaping a hash-order prefix.
                    _ = f.refs.fetchSub(1, .monotonic);
                    for (cands.items) |pinned| _ = pinned.refs.fetchSub(1, .monotonic);
                    cands.clearRetainingCapacity();
                    return;
                };
            }
        }

        // Sort by `rel` for deterministic unlink order (matching `cullBatch`).
        std.mem.sort(*Cached, cands.items, {}, struct {
            fn lessThan(_: void, a: *Cached, b: *Cached) bool {
                return std.mem.order(u8, a.rel, b.rel) == .lt;
            }
        }.lessThan);

        // Phase 2: close idle fds and filter out pinned/non-empty entries outside `store.mu`
        // (`lastSet` stops at the first set bit from the end).
        var n_evict: usize = 0;
        for (cands.items) |f| {
            var evict = false;
            f.mu.lockUncancelable(self.io);
            // Gate fd close on `!dead`, `refs == 2` (map + this pin), `!content_active`,
            // no fills, and `!xferBusy()` so closing cannot hand the fd number to a new
            // open while a warm read, sendfile, `copyIntoCache`, or detached holder uses it.
            if (!f.dead.load(.acquire) and
                f.refs.load(.acquire) == 2 and
                !f.content_active.load(.seq_cst) and
                f.filling.count() == 0 and
                !f.xferBusy() and
                now_sec -| f.last_access.load(.monotonic) >= min_idle_secs)
            {
                if (f.cache_fd >= 0) {
                    sys.close(f.cache_fd);
                    f.cache_fd = -1;
                }
                evict = f.bits.lastSet() == null;
            }
            f.mu.unlock(self.io);
            if (evict and self.pinExists(f.rel)) evict = false;
            if (evict) {
                cands.items[n_evict] = f;
                n_evict += 1;
            } else {
                self.releaseFile(f);
            }
        }
        if (n_evict == 0) return;

        // Phase 3: detach under `store.mu` and claim `disk_ops` so pin recheck/unlinks
        // run outside `store.mu` while same-path ops wait until `purge_epoch` bumps.
        for (cands.items[0..n_evict]) |f| {
            const claimed = blk: {
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                // refs == 2 means only `self.files` (1) + our reapIdle pin (1).
                if (f.dead.load(.acquire) or f.refs.load(.acquire) != 2 or self.disk_ops.contains(f.rel))
                    break :blk false;
                f.mu.lockUncancelable(self.io);
                const still_empty = f.filling.count() == 0 and f.bits.lastSet() == null;
                if (!still_empty) {
                    f.mu.unlock(self.io);
                    break :blk false;
                }
                self.disk_ops.ensureUnusedCapacity(self.gpa, 1) catch {
                    f.mu.unlock(self.io);
                    break :blk false;
                };
                if (!self.files.remove(f.rel)) {
                    f.mu.unlock(self.io);
                    break :blk false;
                }
                // Stamp `dead` under `f.mu` and drop map ref; our pin keeps `refs == 1`
                // so `f.rel` stays valid through out-of-lock purge until `releaseFile`.
                f.dead.store(true, .release);
                f.mu.unlock(self.io);
                _ = f.refs.fetchSub(1, .release);
                self.disk_ops.putAssumeCapacity(f.rel, {});
                break :blk true;
            };
            if (!claimed) {
                self.releaseFile(f);
                continue;
            }
            if (!self.pinExists(f.rel)) self.purgeArtifacts(f.rel);
            self.mu.lockUncancelable(self.io);
            _ = self.disk_ops.remove(f.rel);
            // Bump `purge_epoch` (like `forget`) so racing `get()` builders discard stale bits.
            self.bumpPurgeEpochLocked(f.rel);
            self.disk_ops_cond.broadcast(self.io);
            self.mu.unlock(self.io);
            self.releaseFile(f);
        }
    }

    pub fn openCache(self: *Store, file: *Cached) i32 {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        return self.openCacheUnlocked(file);
    }

    /// Releases a `beginFill` claim without setting bits or digests (only abort entry point).
    pub fn abortFill(self: *Store, file: *Cached, idx: u32, now_sec: i64) void {
        _ = self.finishPiece(file, idx, false, 0, null, now_sec);
    }

    /// Completes a `beginFill` claim under `file.mu`; if `ok` and generation/geometry
    /// match, sets bit `idx` and records optional trusted `hash` (retaining digests across
    /// `punchPiece`; content invalidations drop them via `clearHashes`). Internal to fill
    /// paths; external aborts use `abortFill`.
    fn finishPiece(self: *Store, file: *Cached, idx: u32, ok: bool, fill_len: u32, hash: ?[piece.digest_len]u8, now_sec: i64) bool {
        var marked = false;
        var target_gen: u64 = 0;
        var is_set = false;
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            // Racing `forget` stamped `dead`: drop claim without recreating a sidecar.
            if (file.dead.load(.acquire)) {
                _ = file.filling.remove(idx);
                file.fill_cond.broadcast(self.io);
                return false;
            }
            const gen = file.filling.get(idx);
            _ = file.filling.remove(idx);
            if (ok) {
                // Re-check `writes` under `file.mu`: a truncate/distrust/reconcile
                // after `completeFill`'s pre-I/O check bumps `writes`.
                if (gen) |g| {
                    // Gate on both `writes` (catches truncate/distrust/reconcile) and current
                    // `piece.len` (catches a write-through grow that widened this piece before
                    // bumping `writes` in `copyIntoCache`, preventing a short fill from marking
                    // a widened piece).
                    if (g == file.writes and piece.len(file.size, idx, self.piece_size) == fill_len and idx < file.bits.nbits and !file.invalPending()) {
                        file.bits.set(idx);
                        file.cull_empty.store(false, .release);
                        file.bits_gen += 1;
                        target_gen = file.bits_gen;
                        marked = true;
                        // Stamp access on completion so slow fills (> `recency_secs`) are not punched before read.
                        file.touch(now_sec);
                        if (hash) |h| {
                            if (file.hashes.getOrPut(self.gpa, idx)) |gop| {
                                // Dirty manifest only on new/changed digest (peer fills already
                                // match manifest digests and must not rewrite it on close).
                                if (!gop.found_existing or !piece.digestEql(&gop.value_ptr.*, &h)) {
                                    gop.value_ptr.* = h;
                                    file.markManifestDirty();
                                }
                            } else |err| {
                                std.log.warn("cannot record trusted hash for {s} piece {d} ({t}); piece verifies by refill", .{ file.rel, idx, err });
                            }
                        }
                    }
                }
            }
            // Broadcast before unlocking `file.mu` (zero VFS I/O under `file.mu`) so
            // `beginFill` waiters wake immediately and warm reads do not stall on sidecars.
            file.fill_cond.broadcast(self.io);
            is_set = marked or file.bits.get(idx);
        }
        if (marked) self.persistSidecar(file, target_gen);
        return is_set;
    }

    /// Shared claim/sample outcome for FUSE and peer `/data` fill paths.
    pub const FillClaim = union(enum) {
        /// Already filled, including by a concurrent filler that finished
        /// while we waited on its claim.
        filled,
        /// Entry died (`forget` raced) or shrank below `idx`; caller moves on
        /// without error and leaves the piece unmarked.
        raced,
        /// Byte length to fill.
        len: u32,
    };

    /// Atomically checks bit, samples byte length, and claims exclusive fill of `idx`
    /// under `file.mu` (preventing truncate geometry races). Propagates OOM instead of
    /// spinning forever.
    pub fn beginFill(self: *Store, file: *Cached, idx: u32, now_sec: i64) !FillClaim {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        while (true) {
            if (file.dead.load(.acquire) or file.invalPending() or idx >= file.bits.nbits) return .raced;
            if (file.bits.get(idx)) return .filled;
            const gop = try file.filling.getOrPut(self.gpa, idx);
            if (gop.found_existing) {
                // Wait on `fill_cond` so concurrent cold-piece readers wake immediately on finish.
                file.fill_cond.waitUncancelable(self.io, &file.mu);
                continue;
            }
            gop.value_ptr.* = file.writes;
            // Stamp access so `punchPiece` recency recheck cannot cull an in-flight fill.
            file.touch(now_sec);
            const ln = piece.len(file.size, idx, self.piece_size);
            if (ln == 0) {
                // Truncate shrank past `idx`: release claim unmarked without persisting.
                _ = file.filling.remove(idx);
                file.fill_cond.broadcast(self.io);
                return .raced;
            }
            return .{ .len = ln };
        }
    }

    /// Writes `buf` for a claimed fill and marks `idx` only if all bytes reach `cache_fd`.
    /// Returns 0 on success (including superseded/invalidated claims), else negative errno.
    /// `now_sec` stamps completion in `finishPiece`; `hash` records the buffer's trusted
    /// digest if known (null leaves piece unhashed until origin fill or manifest load).
    pub fn completeFill(self: *Store, file: *Cached, idx: u32, buf: []const u8, hash: ?[piece.digest_len]u8, now_sec: i64) i32 {
        return self.completeFillMarked(file, idx, buf, hash, now_sec, null);
    }

    /// Like `completeFill`, reporting whether `idx` is marked in `marked_out` under the
    /// same `file.mu` lock. Holds `content_mu` shared (leaving `content_active` false) so
    /// disjoint cold fills run in parallel with warm reads/peer `/data`, while excluding
    /// `copyIntoCache`, `punchPiece`/`punchPieces`, `healPieceIfGen`, and size mutations.
    pub fn completeFillMarked(self: *Store, file: *Cached, idx: u32, buf: []const u8, hash: ?[piece.digest_len]u8, now_sec: i64, marked_out: ?*bool) i32 {
        file.content_mu.lockSharedUncancelable(self.io);
        defer file.content_mu.unlockShared(self.io);

        file.mu.lockUncancelable(self.io);
        const already_set = file.bits.get(idx);
        const skip = blk: {
            if (file.dead.load(.acquire) or file.invalPending() or idx >= file.bits.nbits) break :blk true;
            if (already_set) break :blk true;
            const gen = file.filling.get(idx) orelse break :blk true;
            if (gen != file.writes) break :blk true;
            // Skip pointless pwrite if a grow widened `idx` after claim (`finishPiece` enforces authoritatively).
            if (piece.len(file.size, idx, self.piece_size) != buf.len) break :blk true;
            break :blk false;
        };
        if (skip) {
            _ = file.filling.remove(idx);
            file.fill_cond.broadcast(self.io);
            const is_marked = !file.dead.load(.acquire) and already_set;
            file.mu.unlock(self.io);
            if (marked_out) |m| m.* = is_marked;
            return 0;
        }
        const fd = self.openCacheUnlocked(file);
        if (fd < 0) {
            _ = file.filling.remove(idx);
            file.fill_cond.broadcast(self.io);
            file.mu.unlock(self.io);
            if (marked_out) |m| m.* = false;
            return fd;
        }
        file.mu.unlock(self.io);

        const w = self.writePieceFd(fd, idx, buf);
        const is_marked = self.finishPiece(file, idx, w == 0, @intCast(buf.len), hash, now_sec);
        if (marked_out) |m| m.* = is_marked;
        return w;
    }

    /// True if this node locally mutated or distrusted `file` (`writes != 0`),
    /// forcing origin hydrations instead of potentially stale peer `/have` data.
    pub fn wroteLocally(self: *Store, file: *Cached) bool {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        return file.writes != 0;
    }

    pub fn hasPiece(self: *Store, file: *Cached, idx: u32, now_sec: i64) bool {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Stamp access under `file.mu` so `punchPiece` cannot hole `idx` between probe
        // and read, including across multi-piece hydrations exceeding `recency_secs`.
        file.last_access.store(now_sec, .monotonic);
        return file.bits.get(idx);
    }

    /// Locked bit probe without touching recency (for `ensureRange`/`hydratePiece`
    /// under `xfer`, avoiding unsynchronized reads against `finishPiece`/`copyIntoCache`).
    pub fn bitSet(self: *Store, file: *Cached, idx: u32) bool {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        return file.bits.get(idx);
    }

    /// Copies marked bits for `[start, end)` under one `file.mu` acquisition
    /// (for `ensureRange`, avoiding one lock per piece on multi-piece spans).
    /// `out` must hold `end - start` bits; bits past `nbits` read as clear.
    pub fn rangeBits(self: *Store, file: *Cached, start: u32, end: u32, out: []bool) void {
        std.debug.assert(out.len == end - start);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        var i = start;
        while (i < end) : (i += 1) out[i - start] = file.bits.get(i);
    }

    pub const RangeReady = enum { filled, missing, mismatch };

    /// Stamps recency and checks live geometry + marks for `span` at `file_size`;
    /// returns `.mismatch` if dead or resized (checking the last piece covers earlier ones).
    pub fn touchRangeMatches(self: *Store, file: *Cached, span: piece.Span, file_size: u64, now_sec: i64) RangeReady {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        file.touch(now_sec);
        if (file.dead.load(.acquire)) return .mismatch;
        if (!piece.rangeTracked(span, file_size, self.piece_size)) return .mismatch;
        const cov = piece.cover(span, file_size, self.piece_size);
        if (cov.start >= cov.end) return .filled;
        const last = cov.end - 1;
        if (piece.len(file.size, last, self.piece_size) != piece.len(file_size, last, self.piece_size))
            return .mismatch;
        if (file.bits.allSet(cov.start, cov.end)) return .filled;
        if (file.invalPending() or cov.end > file.bits.nbits) return .mismatch;
        return .missing;
    }

    /// Locked check of liveness, `want_len`, and bit state for peer `hydrateRange`/
    /// `verifyRange` (avoids false corruption heals or sparse hole tails under `xfer`;
    /// reports `.mismatch` when `invalPending()` or OOB so `hydrateRange` skips `HydrateBuf`).
    pub fn pieceReady(self: *Store, file: *Cached, idx: u32, want_len: u32) RangeReady {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (file.dead.load(.acquire)) return .mismatch;
        if (piece.len(file.size, idx, self.piece_size) != want_len) return .mismatch;
        if (file.bits.get(idx)) return .filled;
        if (file.invalPending() or idx >= file.bits.nbits) return .mismatch;
        return .missing;
    }

    /// Cap on manifest blobs read from shared storage (~14 TiB at 8 MiB pieces, 36 B/piece);
    /// larger artifacts are treated as missing (origin fills) to bound untrusted allocations.
    pub const max_manifest_bytes: usize = 64 * 1024 * 1024;

    /// `<origin>/.cluster/manifests`.
    pub fn manifestsDirPath(self: *const Store, buf: []u8) ![*:0]u8 {
        return sys.joinZ(buf, self.origin, proto.manifests_dir);
    }

    /// `<origin>/.cluster/manifests/<hex(blake3(rel))>`.
    pub fn manifestPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        var mname: [2 * piece.digest_len]u8 = undefined;
        const name = piece.manifestName(rel, &mname);
        var mid: [c.PATH_MAX]u8 = undefined;
        const d = try self.manifestsDirPath(&mid);
        return sys.joinZ(buf, std.mem.span(d), name);
    }

    /// Returns trusted digest for `idx` or null (unverifiable -> origin fill). Lazily
    /// loads the origin manifest once per entry size outside `file.mu` (caller must not
    /// hold `file.mu`); retry backoff uses caller monotonic `now_ms` (`manifest_retry_at`).
    /// Concurrent wipes bump `writes` and clear hashes so stale loads do not merge.
    pub const VerifyExpect = union(enum) {
        hash: struct {
            digest: [piece.digest_len]u8,
            writes: u64,
            heal_gen: u64,
        },
        unhashed_ready,
        not_ready,
    };

    /// Caller holds `file.mu`. Classifies piece `idx` at `want_len` for
    /// `peer.verifyRange` in the same critical section that reads `file.hashes`.
    fn classifyVerifyLocked(self: *const Store, file: *const Cached, idx: u32, want_len: u32) VerifyExpect {
        if (file.dead.load(.acquire)) return .not_ready;
        if (piece.len(file.size, idx, self.piece_size) != want_len or !file.bits.get(idx))
            return .not_ready;
        if (file.hashes.get(idx)) |digest|
            return .{ .hash = .{ .digest = digest, .writes = file.writes, .heal_gen = file.heal_gen } };
        return .unhashed_ready;
    }

    /// Single-lock lookup for `peer.verifyRange`: classifies locally first (local hits
    /// or `.not_ready` skip NFS), else loads the manifest if due and returns digest +
    /// `(writes, heal_gen)` or `.unhashed_ready`/`.not_ready`.
    pub fn verifyExpect(self: *Store, file: *Cached, idx: u32, want_len: u32, now_ms: i64) VerifyExpect {
        file.mu.lockUncancelable(self.io);
        const cur = self.classifyVerifyLocked(file, idx, want_len);
        if (cur != .unhashed_ready or
            file.manifest_size == file.size or
            file.manifest_retry_at > now_ms or
            file.manifest_loading)
        {
            file.mu.unlock(self.io);
            return cur;
        }
        file.manifest_loading = true;
        const gen0 = file.writes;
        const size0 = file.size;
        file.mu.unlock(self.io);
        var out: VerifyExpect = .not_ready;
        _ = self.tryLoadManifest(file, idx, gen0, size0, now_ms, want_len, &out);
        return out;
    }

    pub fn expectedHash(self: *Store, file: *Cached, idx: u32, now_ms: i64) ?[piece.digest_len]u8 {
        file.mu.lockUncancelable(self.io);
        // Return local trusted digest without hitting NFS (`tryLoadManifest` fills gaps only).
        if (file.hashes.get(idx)) |h| {
            file.mu.unlock(self.io);
            return h;
        }
        // Retry failed loads after `manifest_retry_ms` (close publish / NFS negative cache);
        // `manifest_loading` singleflights concurrent hydrators.
        if (file.dead.load(.acquire) or
            file.manifest_size == file.size or
            file.manifest_retry_at > now_ms or
            file.manifest_loading)
        {
            file.mu.unlock(self.io);
            return null;
        }
        file.manifest_loading = true;
        const gen0 = file.writes;
        const size0 = file.size;
        file.mu.unlock(self.io);
        return self.tryLoadManifest(file, idx, gen0, size0, now_ms, null, null);
    }

    /// Loads and merges the origin manifest once per size, then clears `manifest_loading`
    /// and returns `file.hashes.get(idx)` in one `file.mu` critical section (2 lock trips
    /// total with `expectedHash`; 1 NFS stat via `fstat` in `readFileAllocNoFollowStat`).
    fn tryLoadManifest(self: *Store, file: *Cached, idx: u32, gen0: u64, size0: u64, now_ms: i64, verify_want_len: ?u32, verify_out: ?*VerifyExpect) ?[piece.digest_len]u8 {
        const Outcome = union(enum) {
            retry,
            remember_size,
            loaded: struct { mf: piece.Manifest, mst: c.struct_stat },
        };
        var blob: ?[]u8 = null;
        defer if (blob) |b| self.gpa.free(b);
        var entries_to_free: ?[]piece.ManifestEntry = null;
        defer if (entries_to_free) |es| self.gpa.free(es);

        const outcome: Outcome = blk: {
            var pbuf: [c.PATH_MAX]u8 = undefined;
            const p = self.manifestPath(&pbuf, file.rel) catch {
                // Path won't shrink: remember size to avoid retries, and warn why peer fills are unverified.
                std.log.warn("piece manifest path does not fit for {s}; peer fills unverified", .{file.rel});
                break :blk .remember_size;
            };
            var open_errno: i32 = 0;
            var mst: c.struct_stat = undefined;
            const raw = sys.readFileAllocNoFollowStat(self.gpa, p, max_manifest_bytes, &open_errno, &mst) catch |err| switch (err) {
                error.OpenFailed => {
                    // ENOENT is silent ("not yet published"); other open errors warn.
                    // Both retry after `manifest_retry_ms` in case writer publishes on close.
                    if (open_errno != c.ENOENT)
                        std.log.warn("piece manifest open failed for {s} (errno {d}); peer fills unverified", .{ file.rel, open_errno });
                    break :blk .retry;
                },
                error.FileTooBig => {
                    // Oversized manifest won't shrink; remember size to avoid repeated 64 MiB reads.
                    std.log.warn("piece manifest oversized for {s}; peer fills unverified", .{file.rel});
                    break :blk .remember_size;
                },
                else => {
                    std.log.warn("piece manifest read failed for {s}: {t}; peer fills unverified", .{ file.rel, err });
                    break :blk .retry;
                },
            };
            blob = raw;
            const m = piece.manifestDecode(self.gpa, raw) catch {
                // A torn publish heals when the writer retries; retry too.
                std.log.warn("corrupt piece manifest for {s}; peer fills unverified", .{file.rel});
                break :blk .retry;
            };
            // Non-manifest content; retry in case a valid manifest is published later.
            const mf = m orelse break :blk .retry;
            entries_to_free = mf.entries;
            break :blk .{ .loaded = .{ .mf = mf, .mst = mst } };
        };

        // Apply outcome and clear `manifest_loading` under one `file.mu` window; discard
        // stale outcomes if `dead`/`writes`/`size` changed so resets are never clobbered.
        file.mu.lockUncancelable(self.io);
        defer {
            if (verify_out) |vo| vo.* = self.classifyVerifyLocked(file, idx, verify_want_len.?);
            file.manifest_loading = false;
            file.mu.unlock(self.io);
        }
        if (file.dead.load(.acquire) or file.writes != gen0 or file.size != size0)
            return file.hashes.get(idx);
        switch (outcome) {
            .retry => {
                file.manifest_retry_at = now_ms +| self.manifest_retry_ms;
            },
            .remember_size => {
                file.manifest_size = file.size;
            },
            .loaded => |res| {
                const mf = res.mf;
                // Ignore manifests for a different `file_size` or `piece_size` grid.
                if (file.size != mf.file_size or self.piece_size != mf.piece_size) {
                    file.manifest_size = file.size;
                    return file.hashes.get(idx);
                }
                // Identity mismatch on same-size rewrite: retry until writer publishes at close.
                if (mf.identity) |raw_any| {
                    const mid = OriginId.readSized(raw_any[0..mf.identity_len]);
                    if (file.origin_id.known and !OriginId.eql(mid, file.origin_id)) {
                        file.manifest_retry_at = now_ms +| self.manifest_retry_ms;
                        return file.hashes.get(idx);
                    }
                }
                if (file.origin_id.newerThanMtime(res.mst)) {
                    // Manifest predates `origin_id`: retry instead of remembering stale blob.
                    file.manifest_retry_at = now_ms +| self.manifest_retry_ms;
                    return file.hashes.get(idx);
                }
                // Fill gaps only (local origin fills/write-throughs win); pre-reserve to avoid reallocs under `file.mu`.
                const extra: u32 = @intCast(@min(mf.entries.len, std.math.maxInt(u32)));
                file.hashes.ensureTotalCapacity(self.gpa, file.hashes.count() +| extra) catch |err| {
                    std.log.warn("cannot reserve trusted hashes for {s} ({t}); entries still load one by one", .{ file.rel, err });
                };
                for (mf.entries) |e| {
                    const entry = file.hashes.getOrPut(self.gpa, e.idx) catch |err| {
                        std.log.warn("cannot load trusted hash for {s} piece {d} ({t}); piece verifies by refill", .{ file.rel, e.idx, err });
                        continue;
                    };
                    if (!entry.found_existing) {
                        entry.value_ptr.* = e.hash;
                    }
                }
                file.manifest_size = file.size;
            },
        }
        return file.hashes.get(idx);
    }

    /// Publishes trusted hashes to `<origin>/.cluster/manifests/` (filtered to current
    /// size, sorted by `idx`, exact codec so concurrent publishers converge). No-op if
    /// clean or empty. Caller must NOT hold `file.mu` (hits origin; `mf_release` calls
    /// it). Failures log and leave `manifest_dirty` set for retry on next release.
    pub fn publishManifest(self: *Store, file: *Cached) void {
        // Fast clean check before `manifest_mu` so read-only closes avoid contention.
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            if (file.dead.load(.acquire)) return;
            if (!file.manifest_dirty or file.hashes.count() == 0) return;
        }
        // Serialize snapshot -> temp write -> rename -> dirty-clear across concurrent closes.
        file.manifest_mu.lockUncancelable(self.io);
        defer file.manifest_mu.unlock(self.io);

        // Snapshot size, `writes`, `origin_id`, and hashes together under `file.mu` so
        // origin I/O runs unlocked without publishing a mismatched `(size, origin_id)`.
        var entries: std.ArrayList(piece.ManifestEntry) = .empty;
        defer entries.deinit(self.gpa);
        var fsize: u64 = 0;
        var snap_writes: u64 = 0;
        var snap_count: usize = 0;
        var snap_gen: u64 = 0;
        var snap_id = OriginId{};
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            if (file.dead.load(.acquire)) return;
            if (!file.manifest_dirty or file.hashes.count() == 0) return;
            fsize = file.size;
            snap_writes = file.writes;
            snap_count = file.hashes.count();
            snap_gen = file.manifest_gen;
            snap_id = file.origin_id;
            const max_idx = piece.count(fsize, self.piece_size);
            entries.ensureTotalCapacity(self.gpa, snap_count) catch |err| {
                std.log.warn("piece manifest build failed for {s} ({t}); retried on next close", .{ file.rel, err });
                return;
            };
            var it = file.hashes.iterator();
            while (it.next()) |e| {
                if (e.key_ptr.* >= max_idx) continue;
                entries.appendAssumeCapacity(.{ .idx = e.key_ptr.*, .hash = e.value_ptr.* });
            }
        }
        if (entries.items.len == 0) return;
        std.mem.sort(piece.ManifestEntry, entries.items, {}, struct {
            fn lessThan(_: void, a: piece.ManifestEntry, b: piece.ManifestEntry) bool {
                return a.idx < b.idx;
            }
        }.lessThan);
        const id_extra: usize = if (snap_id.known) OriginId.encoded_len else 0;
        const need = piece.manifestLen(entries.items.len) + id_extra;
        const blob = self.gpa.alloc(u8, need) catch |err| {
            std.log.warn("piece manifest build failed for {s} ({t}); retried on next close", .{ file.rel, err });
            return;
        };
        defer self.gpa.free(blob);
        const enc_body = piece.manifestEncode(self.piece_size, fsize, entries.items, blob) catch |err| {
            std.log.warn("piece manifest build failed for {s} ({t}); retried on next close", .{ file.rel, err });
            return;
        };
        const enc: []const u8 = if (!snap_id.known) enc_body else snap_id.appendTo(blob, enc_body);

        var pbuf: [c.PATH_MAX]u8 = undefined;
        const p = self.manifestPath(&pbuf, file.rel) catch {
            std.log.warn("piece manifest publish failed for {s}; path does not fit; retried on next close", .{file.rel});
            return;
        };
        var tbuf: [c.PATH_MAX]u8 = undefined;
        // Per-publish temp name (`.tmp.<pid>.<manifest_seq>`): `pid` separates nodes
        // publishing the same content-hashed path; `manifest_seq` separates concurrent
        // FUSE release threads without naming OS thread IDs.
        const ztmp = blk: {
            var sbuf: [32]u8 = undefined;
            const ext = std.mem.print(&sbuf, ".tmp.{d}.{d}", .{
                sys.pidSelf(),
                self.manifest_seq.fetchAdd(1, .monotonic),
            }) catch ".tmp";
            break :blk sys.appendExt(&tbuf, p, ext) catch {
                std.log.warn("piece manifest publish failed for {s}; temp path does not fit; retried on next close", .{file.rel});
                return;
            };
        };
        var w = sys.writeFileNoFollow(ztmp, enc);
        if (w == -c.ENOENT) {
            // Lazy-create `.cluster/manifests` on ENOENT (matches lease publish; avoids
            // per-publish failed mkdirs). PATH_MAX errors fail on the retry write below.
            // Surface mkdir errno instead of masking it behind the retry's ENOENT.
            var mid: [c.PATH_MAX]u8 = undefined;
            if (self.manifestsDirPath(&mid)) |d| {
                const mrc = sys.mkdirAll(std.mem.span(d), 0o755);
                if (mrc != 0) {
                    std.log.warn("piece manifest publish failed for {s} (errno {d}); retried on next close", .{ file.rel, -mrc });
                    return;
                }
            } else |_| {}
            w = sys.writeFileNoFollow(ztmp, enc);
        }
        if (w != 0) {
            _ = sys.unlink(ztmp);
            std.log.warn("piece manifest publish failed for {s} (errno {d}); retried on next close", .{ file.rel, -w });
            return;
        }
        const re = sys.rename(ztmp, p);
        if (re != 0) {
            _ = sys.unlink(ztmp);
            std.log.warn("piece manifest rename failed for {s} (errno {d}); retried on next close", .{ file.rel, -re });
            return;
        }
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Clear `manifest_dirty` only if no digest, overwrite, or resize landed during publish.
        if (file.dead.load(.acquire)) return;
        if (file.manifest_dirty and
            file.manifest_gen == snap_gen and
            file.writes == snap_writes and
            file.size == fsize and
            file.hashes.count() == snap_count)
        {
            file.manifest_dirty = false;
        }
    }

    /// Self-heals a piece that failed at-rest verification (`peer.verifyRange`) by
    /// clearing its bit under `content_mu -> file.mu` (bytes stay unpunched; trusted
    /// digest stays for refill verification; `hydratePiece` rejects torn refills).
    /// Returns true only if live, `(writes, heal_gen)` and `want_len` still match, and
    /// bit `idx` was set, preventing false eviction or double-counting after concurrent
    /// rewrite/resize/forget/heal.
    pub fn healPieceIfGen(self: *Store, file: *Cached, idx: u32, want_writes: u64, want_heal_gen: u64, want_len: u32) bool {
        self.lockContent(file);
        defer self.unlockContent(file);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (file.dead.load(.acquire)) return false;
        if (file.writes != want_writes or file.heal_gen != want_heal_gen) return false;
        if (piece.len(file.size, idx, self.piece_size) != want_len) return false;
        if (!file.bits.get(idx)) return false;
        file.bits.clear(idx);
        file.markInvalidatedUnderXfer();
        file.heal_gen += 1;
        _ = self.saveBits(file, false);
        return true;
    }

    /// Clears all trusted hashes and manifest-load state under `file.mu` (on size
    /// change, `distrust`, `forget`, or `mf_truncate`) and marks `manifest_dirty` so
    /// the next release republishes.
    pub fn clearHashes(_: *Store, file: *Cached) void {
        file.hashes.clearRetainingCapacity();
        file.manifest_size = null;
        file.manifest_retry_at = 0;
        file.markManifestDirty();
    }

    /// Caller holds `file.mu`. True when every piece overlapping `span` at `file_size`
    /// is marked filled. Returns false for ranges past `piece.rangeTracked` (`u32`
    /// piece-index clamp) so empty `cover()` tails never read as hits.
    pub fn rangeFilled(file: *Cached, span: piece.Span, file_size: u64, piece_size: u32) bool {
        if (!piece.rangeTracked(span, file_size, piece_size)) return false;
        const cov = piece.cover(span, file_size, piece_size);
        return file.bits.allSet(cov.start, cov.end);
    }

    /// Writes `buf` at piece `idx` into `fd` (`finishPiece` sets the bit on success).
    fn writePieceFd(self: *Store, fd: c_int, idx: u32, buf: []const u8) i32 {
        const off = piece.offset(idx, self.piece_size);
        const n = sys.pwriteAll(fd, buf, off);
        if (n < 0) return @intCast(n);
        sys.fadviseDontneed(fd, off, buf.len);
        return 0;
    }

    /// Claims an in-flight cache-fd transfer in `active_epoch` (pair with `endXferEpoch`).
    /// Wait-free on uncontended warm reads via Dekker `seq_cst` against `lockContent`
    /// (`xfer.fetchAdd(unit, .seq_cst)` + `content_active.load(.seq_cst)`): either a
    /// concurrent mutator sees `xferBusy()`, or this caller sees `content_active` and
    /// serializes on shared `content_mu` (still parallel with other readers/`completeFill`).
    /// Switches once to an undrained epoch if an invalidation just flipped `active_epoch`.
    /// (`readCache` bumps `xfer` directly so it can abort `punchPiece` at post-`saveBits` recheck.)
    pub fn beginXferEpoch(self: *Store, file: *Cached) u1 {
        var epoch: u1 = @truncate(file.xfer.load(.monotonic) >> 31);
        var prev = file.xfer.fetchAdd(Cached.xferUnit(epoch), .seq_cst);
        std.debug.assert(Cached.xferCount(prev, epoch) < Cached.xfer_count_mask);
        if (!file.content_active.load(.seq_cst)) {
            if ((prev & Cached.xferDrainBit(epoch)) == 0) return epoch;
            // Raced invalidation on `epoch`: switch once if the other epoch is undrained.
            if ((prev & Cached.xferDrainBit(epoch ^ 1)) == 0) {
                file.releaseXferEpoch(epoch);
                epoch ^= 1;
                prev = file.xfer.fetchAdd(Cached.xferUnit(epoch), .seq_cst);
                std.debug.assert(Cached.xferCount(prev, epoch) < Cached.xfer_count_mask);
                if (!file.content_active.load(.seq_cst)) return epoch;
            } else {
                return epoch;
            }
        }
        file.releaseXferEpoch(epoch);
        file.content_mu.lockSharedUncancelable(self.io);
        const e2: u1 = @truncate(file.xfer.load(.monotonic) >> 31);
        const p2 = file.xfer.fetchAdd(Cached.xferUnit(e2), .seq_cst);
        std.debug.assert(Cached.xferCount(p2, e2) < Cached.xfer_count_mask);
        file.content_mu.unlockShared(self.io);
        return e2;
    }

    pub fn endXferEpoch(_: *Store, file: *Cached, epoch: u1) void {
        file.releaseXferEpoch(epoch);
    }

    /// Epoch-0 compatibility wrapper pairing `beginXfer`/`endXfer` without an epoch token.
    pub fn beginXfer(self: *Store, file: *Cached) void {
        const prev = file.xfer.fetchAdd(Cached.xferUnit(0), .seq_cst);
        std.debug.assert(Cached.xferCount(prev, 0) < Cached.xfer_count_mask);
        if (!file.content_active.load(.seq_cst)) return;
        file.releaseXferEpoch(0);
        file.content_mu.lockSharedUncancelable(self.io);
        const p2 = file.xfer.fetchAdd(Cached.xferUnit(0), .seq_cst);
        std.debug.assert(Cached.xferCount(p2, 0) < Cached.xfer_count_mask);
        file.content_mu.unlockShared(self.io);
    }

    pub fn endXfer(_: *Store, file: *Cached) void {
        file.releaseXferEpoch(0);
    }

    pub fn readCache(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64) isize {
        // Claim `xfer` before `openCache` so a read waiting on `file.mu` is visible to
        // `punchPiece`'s post-`saveBits` recheck and cannot read hole zeros.
        const ep: u1 = @truncate(file.xfer.load(.monotonic) >> 31);
        const prev = file.xfer.fetchAdd(Cached.xferUnit(ep), .monotonic);
        std.debug.assert(Cached.xferCount(prev, ep) < Cached.xfer_count_mask);
        defer file.releaseXferEpoch(ep);
        const fd = self.openCache(file);
        return preadCacheFd(file, fd, buf, off, now_sec);
    }

    /// `pread` on an opened `cache_fd` outside `file.mu` (caller holds `xfer`);
    /// returns negative `fd` unchanged.
    fn preadCacheFd(file: *Cached, fd: i32, buf: []u8, off: u64, now_sec: i64) isize {
        if (fd < 0) return fd;
        file.touch(now_sec);
        return sys.preadAll(fd, buf, off);
    }

    /// Serves a read from cache, falling back to origin on cache open/pread failure or
    /// bytes past `piece.trackedEnd` (untracked sparse tails). Claims `beginXferEpoch`
    /// before `file.mu` so no punch, overwrite, or truncate lands between unlock and `pread`.
    pub fn readServed(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64, cache_hit: ?*bool) isize {
        const ep = self.beginXferEpoch(file);
        defer self.endXferEpoch(file, ep);
        file.mu.lockUncancelable(self.io);
        return self.readServedLocked(file, buf, off, now_sec, cache_hit, false);
    }

    /// Like `readServed` for callers already holding `beginXferEpoch` without `file.mu`
    /// (`serveHydrated`, `streamRange`). Re-checks `rangeFilled` under `file.mu` so a
    /// concurrent shrink/grow or wipe falls back to `originPread` instead of sparse zeros.
    pub fn readServedClaimed(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64, cache_hit: ?*bool) isize {
        file.mu.lockUncancelable(self.io);
        return self.readServedLocked(file, buf, off, now_sec, cache_hit, true);
    }

    /// Like `readServed` for callers already holding `file.mu` and `beginXferEpoch`
    /// (`mf_read`); releases `file.mu` before any I/O.
    pub fn readServedHeld(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64, cache_hit: ?*bool) isize {
        return self.readServedLocked(file, buf, off, now_sec, cache_hit, false);
    }

    /// Caller holds both `xfer` and `file.mu`. `check_bits` re-verifies
    /// `rangeFilled` under `file.mu` before trusting `cache_fd` (true for
    /// `readServedClaimed`, whose caller dropped `file.mu` after hydration).
    fn readServedLocked(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64, cache_hit: ?*bool, check_bits: bool) isize {
        if (cache_hit) |hit| hit.* = false;
        const fsize = file.size;
        const dead = file.dead.load(.acquire);
        const clamped_len: usize = if (dead)
            buf.len
        else if (off >= fsize)
            0
        else
            @min(buf.len, @as(usize, @intCast(fsize - off)));
        const filled = !check_bits or dead or clamped_len == 0 or
            rangeFilled(file, .{ .off = off, .len = clamped_len }, fsize, self.piece_size);
        // Resolve `cache_fd` under the same `file.mu` window, then unlock before `pread`.
        const fd: i32 = if (!dead and filled and clamped_len > 0) self.openCacheUnlocked(file) else -1;
        file.mu.unlock(self.io);
        // Dead entry (raced `forget`): fall back to origin (ENOENT if unlinked) instead
        // of serving sparse holes from the surviving `cache_fd`.
        if (dead) return self.originPread(file.rel, buf, off);
        // Clamp to `fsize`: a concurrent shrink under `xfer` defers `ftruncate`,
        // leaving `cache_fd` longer than `fsize`.
        if (off >= fsize) return 0;
        const slice = buf[0..clamped_len];
        if (!filled or !piece.rangeTracked(.{ .off = off, .len = slice.len }, fsize, self.piece_size))
            return self.originPread(file.rel, slice, off);
        if (slice.len == 0) {
            if (cache_hit) |hit| hit.* = true;
            return 0;
        }
        const n = preadCacheFd(file, fd, slice, off, now_sec);
        if (n >= 0) {
            if (cache_hit) |hit| hit.* = true;
            return n;
        }
        std.log.warn("cache read failed for {s} (errno {d}); serving from origin", .{ file.rel, -n });
        return self.originPread(file.rel, slice, off);
    }

    /// Refuses intermediate symlink components under the origin root.
    /// `O_NOFOLLOW` covers only the final component; a planted intermediate
    /// dir symlink (e.g. `evil -> /etc`) would otherwise redirect pread/write
    /// outside the origin. `relOk` already bans `.`/`..`; each prefix up to
    /// the parent is `lstat`-checked. Returns `-ELOOP` on a symlink, else 0.
    /// Residual TOCTOU (swap after check) needs `openat2(RESOLVE_BENEATH)`;
    /// this closes the steady-state planted-link case the final-component
    /// guard already assumes handled.
    pub fn originIntermediatesOk(self: *const Store, rel: []const u8) i32 {
        return sys.intermediatesOk(self.origin, rel);
    }

    /// Opens `rel` on origin read-only (`O_NOFOLLOW | O_NONBLOCK`, matching `originPread`);
    /// returns negative errno on failure. Caller closes (amortizes NFS open across span fills).
    pub fn originOpenRead(self: *Store, rel: []const u8) c_int {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) {
            self.noteOriginIo(rel, irc, "read");
            return irc;
        }
        var path: [c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&path, rel) catch return -c.ENAMETOOLONG;
        const fd = sys.open(p, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) {
            const rc = sys.negErrno();
            self.noteOriginIo(rel, rc, "read");
            return rc;
        }
        return fd;
    }

    /// `pread` from an `originOpenRead` fd (returns negative `fd` unchanged).
    pub fn originPreadFd(self: *Store, rel: []const u8, fd: c_int, buf: []u8, off: u64) isize {
        if (fd < 0) return fd;
        const n = sys.preadAll(fd, buf, off);
        self.noteOriginIo(rel, if (n < 0) @intCast(n) else 0, "read");
        return n;
    }

    pub fn originPread(self: *Store, rel: []const u8, buf: []u8, off: u64) isize {
        // `O_NOFOLLOW` rejects planted origin symlinks (ELOOP); `O_NONBLOCK` prevents
        // FIFOs from hanging FUSE/peer workers (ignored on regular files).
        const fd = self.originOpenRead(rel);
        if (fd < 0) return fd;
        defer sys.close(fd);
        return self.originPreadFd(rel, fd, buf, off);
    }

    pub fn originPwrite(self: *Store, rel: []const u8, buf: []const u8, off: u64) isize {
        return self.originPwriteWithIo(rel, buf, off, sys.pwriteAll, sys.closeWrite);
    }

    /// Like `originPwrite`, also `fstat`s the write fd before close so callers
    /// (FUSE `mf_write`) avoid a second path lookup (`statOrigin` retry loop)
    /// and its TOCTOU window: one intermediates walk + open serves both.
    /// `stat_out` valid only when return >= 0. Failed `closeWrite` after a
    /// landed write reports its errno (delayed NFS errors), mirroring
    /// `originPwriteWithIo`; on any failure the entry is `distrust`ed.
    pub fn originPwriteStat(self: *Store, rel: []const u8, buf: []const u8, off: u64, stat_out: *c.struct_stat) isize {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) {
            self.noteOriginIo(rel, irc, "write");
            self.distrust(rel);
            return irc;
        }
        var path: [c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&path, rel) catch return -c.ENAMETOOLONG;
        // `O_NOFOLLOW` blocks planted-symlink redirects; `O_NONBLOCK` fails reader-less
        // FIFOs with ENXIO instead of hanging FUSE writes (matches `originPwriteWithIo`).
        const fd = sys.open(p, c.O_WRONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) {
            const rc = sys.negErrno();
            self.noteOriginIo(rel, rc, "write");
            return rc;
        }
        const n = sys.pwriteAll(fd, buf, off);
        // `fstat` before `closeWrite`: same inode we wrote, no path race.
        const frc = if (n >= 0) sys.fstat(fd, stat_out) else 0;
        const cr = sys.closeWrite(fd);
        const rc: i32 = if (n < 0) @intCast(n) else if (frc != 0) frc else if (cr != 0) cr else 0;
        self.noteOriginIo(rel, rc, "write");
        if (rc != 0) {
            self.distrust(rel);
            return rc;
        }
        return n;
    }

    fn originPwriteWithIo(self: *Store, rel: []const u8, buf: []const u8, off: u64, comptime write: anytype, comptime close: anytype) isize {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) {
            self.noteOriginIo(rel, irc, "write");
            self.distrust(rel);
            return irc;
        }
        var path: [c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&path, rel) catch return -c.ENAMETOOLONG;
        // `O_NOFOLLOW` blocks planted-symlink redirects; `O_NONBLOCK` fails reader-less
        // FIFOs with ENXIO instead of hanging FUSE writes.
        const fd = sys.open(p, c.O_WRONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) {
            const rc = sys.negErrno();
            self.noteOriginIo(rel, rc, "write");
            return rc;
        }
        const n = write(fd, buf, off);
        const cr = close(fd);
        const rc: i32 = if (n < 0) @intCast(n) else if (cr != 0) cr else 0;
        self.noteOriginIo(rel, rc, "write");
        if (rc != 0) {
            self.distrust(rel);
            return rc;
        }
        return n;
    }

    /// `fsync`/`fdatasync` on origin (wiring prevents FUSE `no_fsync` from faking NFS
    /// COMMIT). Opens `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (COMMIT is per-inode, so
    /// readers can fsync unwritable files; matches `originPread` symlink/FIFO guards).
    pub fn originFsync(self: *Store, rel: []const u8, data_only: bool) i32 {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) {
            self.noteOriginIo(rel, irc, if (data_only) "fdatasync" else "fsync");
            return irc;
        }
        var path: [c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&path, rel) catch return -c.ENAMETOOLONG;
        const what: []const u8 = if (data_only) "fdatasync" else "fsync";
        const fd = sys.open(p, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) {
            const rc = sys.negErrno();
            self.noteOriginIo(rel, rc, what);
            return rc;
        }
        const sc = if (data_only) sys.fdatasync(fd) else sys.fsync(fd);
        sys.close(fd);
        self.noteOriginIo(rel, sc, what);
        return sc;
    }

    /// `statfs` on origin via `O_NOFOLLOW` open (`statfsNoFollow`), preventing planted
    /// symlinks (or lstat->statfs TOCTOU) from leaking another filesystem's stats.
    pub fn originStatfs(self: *const Store, rel: []const u8, vs: *c.struct_statfs) i32 {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) return irc;
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        return sys.statfsNoFollow(p, vs);
    }

    /// Unlinks `rel` on origin and drops cache state (FUSE-retry idempotent: ENOENT -> 0,
    /// matching `rmdirOrigin`; dirs keep EISDIR). Calls `forget` both before and after
    /// unlink (including on ENOENT) so crashes/retries cannot leave stale sidecars;
    /// skips `forget` for empty `rel` (FUSE "/") to avoid targeting `cache/data`.
    pub fn unlinkOrigin(self: *Store, rel: []const u8) i32 {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) return irc;
        var buf: [c.PATH_MAX]u8 = undefined;
        const op = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        if (rel.len != 0) self.forget(rel);
        const rc = sys.unlink(op);
        // Drop any entry rebuilt between the first `forget` and `unlink`.
        if (rel.len != 0) self.forget(rel);
        if (rc == -c.ENOENT) return 0;
        return rc;
    }

    /// Renames `orel` -> `nrel` on origin via `renameat2` (`flags` preserved for
    /// `RENAME_NOREPLACE`/`RENAME_EXCHANGE`), calling `forget` on non-empty names before
    /// and after (even on error) so retries cannot leave pre-rename sidecars.
    pub fn renameOrigin(self: *Store, orel: []const u8, nrel: []const u8, flags: c_uint) i32 {
        const irc_a = self.originIntermediatesOk(orel);
        if (irc_a != 0) return irc_a;
        const irc_b = self.originIntermediatesOk(nrel);
        if (irc_b != 0) return irc_b;
        var a: [c.PATH_MAX]u8 = undefined;
        var b: [c.PATH_MAX]u8 = undefined;
        const oa = self.originPath(&a, orel) catch return -c.ENAMETOOLONG;
        const ob = self.originPath(&b, nrel) catch return -c.ENAMETOOLONG;
        // `RENAME_EXCHANGE` is self-inverse: check `exchange_ring` (keyed by names,
        // inode/OriginId pair, and purge epochs) so a FUSE retry after a lost reply
        // converges without swapping back; any intervening mutation runs for real.
        const is_exchange = (flags & c.RENAME_EXCHANGE) != 0 and !std.mem.eql(u8, orel, nrel);
        if (is_exchange) {
            var sa: c.struct_stat = undefined;
            var sb: c.struct_stat = undefined;
            if (sys.lstatPath(oa, &sa) == 0 and sys.lstatPath(ob, &sb) == 0 and
                (sa.st_mode & c.S_IFMT) == @as(u32, @intCast(c.S_IFREG)) and
                (sb.st_mode & c.S_IFMT) == @as(u32, @intCast(c.S_IFREG)) and
                sa.st_ino != 0 and sb.st_ino != 0)
            {
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                const ida = OriginId.fromStat(sa);
                const idb = OriginId.fromStat(sb);
                const ea = self.purgeEpochLocked(orel);
                const eb = self.purgeEpochLocked(nrel);
                for (&self.exchange_ring) |*slot| {
                    if (slot.used and std.mem.eql(u8, slot.a, orel) and std.mem.eql(u8, slot.b, nrel) and
                        slot.id_a.eql(ida) and slot.id_b.eql(idb) and slot.epoch_a == ea and slot.epoch_b == eb)
                    {
                        return 0;
                    }
                }
            }
        }
        if (!std.mem.eql(u8, orel, nrel)) {
            if (orel.len != 0) self.forget(orel);
            if (nrel.len != 0) self.forget(nrel);
        }
        const e = sys.renameAt2(c.AT_FDCWD, oa, c.AT_FDCWD, ob, flags);
        if (!std.mem.eql(u8, orel, nrel)) {
            if (orel.len != 0) self.forget(orel);
            if (nrel.len != 0) self.forget(nrel);
            if (is_exchange and e == 0) {
                var sa: c.struct_stat = undefined;
                var sb: c.struct_stat = undefined;
                if (sys.lstatPath(oa, &sa) == 0 and sys.lstatPath(ob, &sb) == 0 and sa.st_ino != 0 and sb.st_ino != 0) {
                    const na = self.gpa.dupe(u8, orel) catch null;
                    const nb = if (na != null) self.gpa.dupe(u8, nrel) catch null else null;
                    self.mu.lockUncancelable(self.io);
                    defer self.mu.unlock(self.io);
                    const slot = &self.exchange_ring[self.exchange_ring_next];
                    self.exchange_ring_next = (self.exchange_ring_next + 1) % self.exchange_ring.len;
                    if (slot.used) {
                        self.gpa.free(slot.a);
                        self.gpa.free(slot.b);
                    }
                    slot.* = .{};
                    if (na) |x| {
                        if (nb) |y| {
                            slot.a = x;
                            slot.b = y;
                            slot.id_a = OriginId.fromStat(sa);
                            slot.id_b = OriginId.fromStat(sb);
                            slot.epoch_a = self.purgeEpochLocked(orel);
                            slot.epoch_b = self.purgeEpochLocked(nrel);
                            slot.used = true;
                        } else {
                            self.gpa.free(x);
                        }
                    }
                }
            }
            // FUSE retry convergence: ENOENT with a non-dir at destination proves a
            // prior rename succeeded before a lost reply -> return 0. Excluded for
            // `RENAME_NOREPLACE`, where an existing destination is a refused collision.
            if (e == -c.ENOENT and (flags & c.RENAME_NOREPLACE) == 0) {
                var lst: c.struct_stat = undefined;
                if (sys.lstatPath(ob, &lst) == 0 and (lst.st_mode & c.S_IFMT) != c.S_IFDIR) return 0;
            }
        }
        return e;
    }

    /// Origin `mkdir` with FUSE-retry convergence: EEXIST on an existing directory
    /// returns 0 (including empty `rel`); non-directories keep EEXIST.
    pub fn mkdirOrigin(self: *const Store, rel: []const u8, mode: c.mode_t) i32 {
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) return irc;
        var buf: [c.PATH_MAX]u8 = undefined;
        const op = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const rc = sys.mkdir(op, mode);
        if (rc != -c.EEXIST) return rc;
        var lst: c.struct_stat = undefined;
        if (sys.lstatPath(op, &lst) != 0) return rc;
        if ((lst.st_mode & c.S_IFMT) == c.S_IFDIR) return 0;
        return rc;
    }

    /// Origin `rmdir` with FUSE-retry convergence: ENOENT returns 0; non-dir/non-empty
    /// keep ENOTDIR/ENOTEMPTY; empty `rel` (FUSE "/") returns EBUSY.
    pub fn rmdirOrigin(self: *const Store, rel: []const u8) i32 {
        if (rel.len == 0) return -c.EBUSY;
        const irc = self.originIntermediatesOk(rel);
        if (irc != 0) return irc;
        var buf: [c.PATH_MAX]u8 = undefined;
        const op = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const rc = sys.rmdir(op);
        if (rc == -c.ENOENT) return 0;
        return rc;
    }

    /// Before growing past a non-piece-aligned `file.size`, clears the short last piece's
    /// mark and stale digest so warm reads cannot serve hole zeros (`copyIntoCache` re-marks
    /// once complete). Caller holds `file.mu` (and `content_mu` on content-locked paths).
    pub fn dropWideningPieceMark(self: *Store, file: *Cached) void {
        if (file.size == 0 or file.size % @as(u64, self.piece_size) == 0) return;
        const k: u32 = @intCast(@min(file.size / @as(u64, self.piece_size), @as(u64, std.math.maxInt(u32))));
        const cleared = file.bits.get(k);
        if (cleared) {
            file.bits.clear(k);
            std.log.warn("growing {s} widens short piece {d}; its mark dropped and the piece refills", .{ file.rel, k });
        }
        // Hash-only removal rides `manifest_dirty` on close (sidecars don't store hashes);
        // save sidecar only when a bit was cleared to avoid doubling sequential-ingest writes.
        if (file.hashes.remove(k)) file.markManifestDirty();
        if (cleared) {
            file.markInvalidatedUnderXfer();
            _ = self.saveBits(file, false);
        }
    }

    /// Canonical lock pair for size mutations (`content_mu` -> `file.mu`), preventing
    /// concurrent `completeFill` from publishing pre-mutation bytes.
    pub fn lockContentAndState(self: *Store, file: *Cached) void {
        self.lockContent(file);
        file.mu.lockUncancelable(self.io);
    }

    pub fn unlockContentAndState(self: *Store, file: *Cached) void {
        file.mu.unlock(self.io);
        self.unlockContent(file);
    }

    /// Advances `file.size` to `end` and grows `bits` under `lockContentAndState`
    /// (no-op if `end <= file.size`). Preserves marks below old size except a short
    /// unaligned tail piece (`dropWideningPieceMark`).
    pub fn growToLocked(self: *Store, file: *Cached, end: u64) void {
        if (end <= file.size) return;
        self.dropWideningPieceMark(file);
        if (file.xferBusy()) {
            // Defer realloc while `xferBusy()` so active readers' `bits` slice stays valid.
            std.log.warn("bitfield grow deferred for {s} while a read is in flight; appended pieces refill", .{file.rel});
        } else {
            file.bits.resize(self.gpa, piece.count(end, self.piece_size)) catch {
                // On OOM, keep undersized bitfield so appended pieces stay unmarked and refill.
                std.log.warn("bitfield grow failed for {s}; appended pieces refill", .{file.rel});
            };
        }
        file.size = end;
    }

    /// Pre-`originPwrite` snapshot taken by `mf_write` to tie its post-write
    /// cache update to the pre-write entry and purge epoch.
    pub const WriteBase = struct {
        file: ?*Cached,
        writes: u64,
        write_seq: u64,
        epoch: u64,
    };

    /// Samples the live entry (pinned with a reference), its write generation
    /// and sequence, and `purge_epoch` before `mf_write` executes `originPwrite`.
    pub fn snapshotWriteBase(self: *Store, rel: []const u8) WriteBase {
        self.mu.lockUncancelable(self.io);
        const epoch = self.purgeEpochLocked(rel);
        const f = self.files.get(rel);
        if (f) |file| _ = file.refs.fetchAdd(1, .monotonic);
        self.mu.unlock(self.io);
        if (f) |file| {
            file.mu.lockUncancelable(self.io);
            const w = file.writes;
            const seq = file.write_seq;
            file.mu.unlock(self.io);
            return .{ .file = file, .writes = w, .write_seq = seq, .epoch = epoch };
        }
        return .{ .file = null, .writes = 0, .write_seq = 0, .epoch = epoch };
    }

    /// Applies a completed FUSE `mf_write` (`data` at `[off, end)`) to the cache
    /// without resurrecting unlinked/renamed entries or colliding with concurrent mutations.
    pub fn applyWriteThrough(
        self: *Store,
        base: WriteBase,
        rel: []const u8,
        osize: ?u64,
        end: u64,
        off: u64,
        data: []const u8,
        origin_id: OriginId,
        now_sec: i64,
    ) void {
        if (base.file) |bf| {
            if (osize == null) {
                if (bf.dead.load(.acquire)) {
                    // Detach/distrust any replacement entry without resurrecting unlinked paths.
                    self.detachAndDistrust(rel);
                    return;
                }
                std.log.warn("post-write cache could not be updated for {s}; cache marks dropped, pieces refill", .{rel});
                self.distrust(rel);
                return;
            }
            const sz = osize.?;
            var need_detach = false;
            var pre_cfd: ?i32 = null;
            var pre_writes: u64 = 0;
            var do_copy = false;
            {
                self.lockContent(bf);
                defer self.unlockContent(bf);
                {
                    bf.mu.lockUncancelable(self.io);
                    defer bf.mu.unlock(self.io);
                    const foreign_ino = origin_id.known and bf.origin_id.known and origin_id.ino != bf.origin_id.ino;
                    // FUSE replay of the just-applied write: identical span/bytes/
                    // identity with unchanged generations is already converged.
                    if (writeReplayAppliedLocked(bf, end, sz, off, data, origin_id)) return;
                    const external_grow = sz > @max(bf.size, end);
                    // Dead entry, concurrent mutation (`writes`/`write_seq`), shrink, inode swap,
                    // or external growth past our write -> detach/distrust (preserving `pin/`).
                    if (bf.dead.load(.acquire) or
                        bf.writes != base.writes or
                        bf.write_seq != base.write_seq or
                        sz < bf.size or
                        foreign_ino or
                        external_grow)
                    {
                        need_detach = true;
                    } else {
                        const target_size = @max(sz, end);
                        if (target_size > bf.size) self.growToLocked(bf, target_size);
                        bf.touch(now_sec);
                        recordWriteOriginIdLocked(bf, origin_id);
                        bf.write_seq += 1;
                        if (!self.shouldCopyWriteLocked(bf, off, data.len)) {
                            _ = self.finishUncachedWriteLocked(bf, off, data.len);
                            recordWriteAppliedLocked(bf, end, @max(sz, bf.size), data, origin_id);
                            return;
                        }
                        pre_writes = bf.writes;
                        if (!bf.xferBusy()) pre_cfd = self.openCacheUnlocked(bf);
                        do_copy = true;
                    }
                }
                if (do_copy) _ = self.copyIntoCacheLocked(bf, off, data, pre_cfd, pre_writes);
                if (do_copy) {
                    bf.mu.lockUncancelable(self.io);
                    defer bf.mu.unlock(self.io);
                    recordWriteAppliedLocked(bf, end, sz, data, origin_id);
                }
            }
            if (need_detach) self.detachAndDistrust(rel);
            return;
        }

        // No live entry existed before `originPwrite`.
        const sz = osize orelse {
            std.log.warn("post-write cache could not be updated for {s}; cache marks dropped, pieces refill", .{rel});
            self.distrust(rel);
            return;
        };
        const target_size = @max(sz, end);
        const inserted = self.getIdentifiedInner(rel, target_size, origin_id, now_sec, base.epoch, false) catch {
            std.log.warn("cache fill skipped for {s} (no cache entry); reads fall back to origin", .{rel});
            self.detachAndDistrust(rel);
            return;
        };
        const file = switch (inserted) {
            .entry => |f| f,
            // Concurrent purge or live insert raced `base.epoch`: detach/distrust
            // `rel` without inserting a zombie entry for an unlinked path.
            .raced_purge, .raced_live => {
                self.detachAndDistrust(rel);
                return;
            },
        };
        defer self.releaseFile(file);

        var need_detach = false;
        var pre_cfd: ?i32 = null;
        var pre_writes: u64 = 0;
        var do_copy = false;
        {
            self.lockContent(file);
            defer self.unlockContent(file);
            {
                file.mu.lockUncancelable(self.io);
                defer file.mu.unlock(self.io);
                const foreign_ino = origin_id.known and file.origin_id.known and origin_id.ino != file.origin_id.ino;
                if (writeReplayAppliedLocked(file, end, target_size, off, data, origin_id)) return;
                // Abort if another mutation landed between `getIdentifiedInner` and `lockContent`.
                if (file.dead.load(.acquire) or
                    file.size != target_size or
                    file.writes != 0 or
                    file.write_seq != 0 or
                    foreign_ino)
                {
                    need_detach = true;
                } else {
                    file.touch(now_sec);
                    recordWriteOriginIdLocked(file, origin_id);
                    file.write_seq += 1;
                    if (!self.shouldCopyWriteLocked(file, off, data.len)) {
                        _ = self.finishUncachedWriteLocked(file, off, data.len);
                        recordWriteAppliedLocked(file, end, @max(target_size, file.size), data, origin_id);
                        return;
                    }
                    pre_writes = file.writes;
                    if (!file.xferBusy()) pre_cfd = self.openCacheUnlocked(file);
                    do_copy = true;
                }
            }
            if (do_copy) _ = self.copyIntoCacheLocked(file, off, data, pre_cfd, pre_writes);
            if (do_copy) {
                file.mu.lockUncancelable(self.io);
                defer file.mu.unlock(self.io);
                recordWriteAppliedLocked(file, end, target_size, data, origin_id);
            }
        }
        if (need_detach) self.detachAndDistrust(rel);
    }

    /// Applies a completed FUSE `ftruncate(rel, new_size)` using pre-truncate `WriteBase`
    /// and post-truncate origin stat. Concurrent mutations/drift detach and distrust `rel`
    /// (preserving pins). Always wipes bits and hashes even when `bf.size == new_size`
    /// (closes same-tick `truncate(0)` + `truncate(N)`), except a FUSE replay matching
    /// the already-applied identity, size, and generations (`writes`/`write_seq`/`bits_gen`).
    pub fn applyTruncate(
        self: *Store,
        base: WriteBase,
        rel: []const u8,
        new_size: u64,
        osize: ?u64,
        origin_id: OriginId,
    ) i32 {
        const bf = base.file orelse {
            self.detachAndDistrust(rel);
            return 0;
        };
        if (osize == null or osize.? != new_size) {
            self.detachAndDistrust(rel);
            return 0;
        }
        var need_detach = false;
        var ob: ?piece.Bitfield = null;
        var rc: i32 = 0;
        {
            self.lockContentAndState(bf);
            defer self.unlockContentAndState(bf);
            const foreign_ino = origin_id.known and bf.origin_id.known and origin_id.ino != bf.origin_id.ino;
            // Idempotent FUSE replay: identical post-truncate identity/size and unchanged
            // generations (`writes`/`write_seq`/`bits_gen`) -> no-op; any intervening change wipes.
            const replay = bf.truncate_applied and
                bf.truncate_applied_id.eql(origin_id) and
                bf.truncate_applied_size == new_size and
                bf.size == new_size and
                bf.writes == bf.truncate_applied_writes and
                bf.write_seq == bf.truncate_applied_write_seq and
                bf.bits_gen == bf.truncate_applied_bits_gen;
            if (replay and !bf.dead.load(.acquire) and !foreign_ino) {
                // Already applied: nothing to wipe, bump, or save.
            } else if (bf.dead.load(.acquire) or
                bf.writes != base.writes or
                bf.write_seq != base.write_seq or
                foreign_ino)
            {
                need_detach = true;
            } else {
                const want_bits = piece.count(new_size, self.piece_size);
                if (bf.xferBusy()) {
                    @memset(bf.bits.bytes, 0);
                    bf.markInvalidatedUnderXfer();
                    bf.size = new_size;
                } else if (bf.bits.nbits == want_bits) {
                    @memset(bf.bits.bytes, 0);
                    bf.size = new_size;
                } else if (piece.Bitfield.init(self.gpa, want_bits)) |nb| {
                    ob = bf.bits;
                    bf.size = new_size;
                    bf.bits = nb;
                } else |err| {
                    @memset(bf.bits.bytes, 0);
                    bf.writes += 1;
                    bf.write_seq += 1;
                    self.clearHashes(bf);
                    bf.size = new_size;
                    recordWriteOriginIdLocked(bf, origin_id);
                    _ = self.saveBits(bf, false);
                    truncateCacheFd(bf, bf.size);
                    std.log.warn("bitfield alloc failed for {s} after truncate ({t}); cache marks dropped, pieces refill", .{ rel, err });
                    rc = -c.ENOMEM;
                }
                if (rc == 0) {
                    bf.writes += 1;
                    bf.write_seq += 1;
                    recordWriteOriginIdLocked(bf, origin_id);
                    self.clearHashes(bf);
                    _ = self.saveBits(bf, false);
                    truncateCacheFd(bf, bf.size);
                    // Record applied wipe for replay convergence (never recorded on detach).
                    bf.truncate_applied = true;
                    bf.truncate_applied_id = origin_id;
                    bf.truncate_applied_size = new_size;
                    bf.truncate_applied_writes = bf.writes;
                    bf.truncate_applied_write_seq = bf.write_seq;
                    bf.truncate_applied_bits_gen = bf.bits_gen;
                }
            }
        }
        if (ob) |*old| old.deinit(self.gpa);
        if (need_detach) self.detachAndDistrust(rel);
        return rc;
    }

    /// Best-effort cache warmup after `mf_create` detached any prior entry: stats origin
    /// for actual size/identity and inserts via `getIdentifiedInner` only if `purge_epoch` holds.
    pub fn warmupCreated(self: *Store, rel: []const u8, now_sec: i64) !void {
        self.mu.lockUncancelable(self.io);
        const epoch = self.purgeEpochLocked(rel);
        const already_live = self.files.get(rel) != null;
        self.mu.unlock(self.io);
        if (already_live) return;

        var ost: c.struct_stat = undefined;
        if (self.statOrigin(rel, &ost) != 0) return;
        if ((ost.st_mode & c.S_IFMT) != c.S_IFREG) return;
        const osize = sys.sizeFromStat(ost.st_size) orelse return;
        const oid = OriginId.fromStat(ost);

        const res = try self.getIdentifiedInner(rel, osize, oid, now_sec, epoch, false);
        switch (res) {
            .entry => |f| {
                defer self.releaseFile(f);
                // Record size-0 create identity like `applyTruncate` so a FUSE create replay
                // is distinguishable from a distinct second create after writes landed.
                if (osize == 0 and !f.dead.load(.acquire)) {
                    f.mu.lockUncancelable(self.io);
                    defer f.mu.unlock(self.io);
                    if (!f.dead.load(.acquire) and f.size == 0) {
                        recordWriteOriginIdLocked(f, oid);
                        if (f.origin_id.eql(oid)) {
                            f.truncate_applied = true;
                            f.truncate_applied_id = oid;
                            f.truncate_applied_size = 0;
                            f.truncate_applied_writes = f.writes;
                            f.truncate_applied_write_seq = f.write_seq;
                            f.truncate_applied_bits_gen = f.bits_gen;
                        }
                    }
                }
            },
            .raced_purge, .raced_live => {},
        }
    }

    /// Copies local mount write bytes into cache, marks fully spanned pieces, and adopts
    /// post-write `origin_id` (ignoring older same-ino NFS lag). Call only when observed
    /// origin size equals `end`; other sizes use `get()`'s reset.
    pub fn cacheFillIdentified(self: *Store, rel: []const u8, end: u64, off: u64, data: []const u8, origin_id: OriginId, now_sec: i64) void {
        const file = blk: {
            if (self.lookupRef(rel)) |f| break :blk f;
            break :blk self.getIdentified(rel, end, origin_id, now_sec) catch {
                // Log why reads fall back to origin (matching `copyIntoCache`).
                std.log.warn("cache fill skipped for {s} (no cache entry); reads fall back to origin", .{rel});
                return;
            };
        };
        defer self.releaseFile(file);

        // Hold exclusive `content_mu` across both size/identity update and `copyIntoCacheLocked`.
        var dropped: ?piece.Bitfield = null;
        defer if (dropped) |*ob| ob.deinit(self.gpa);
        self.lockContent(file);
        defer self.unlockContent(file);
        var pre_cfd: ?i32 = null;
        var pre_writes: u64 = 0;
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            if (end > file.size) {
                self.growToLocked(file, end);
            } else if (end < file.size) {
                // External shrink (`end < file.size`): reset bits, clear hashes, bump
                // `writes` (invalidates old-gen fills), truncate `cache_fd`, and persist
                // the reset best-effort (like `reconcile`).
                if (!file.xferBusy()) {
                    if (piece.Bitfield.init(self.gpa, piece.count(end, self.piece_size))) |nb| {
                        dropped = file.bits;
                        file.bits = nb;
                        file.size = end;
                        file.writes += 1;
                        // Clear all digests on shrink (matching `reconcile`).
                        self.clearHashes(file);
                        truncateCacheFd(file, end);
                        _ = self.saveBits(file, false);
                    } else |err| {
                        @memset(file.bits.bytes, 0);
                        file.writes += 1;
                        self.clearHashes(file);
                        _ = self.saveBits(file, false);
                        std.log.warn("bitfield shrink failed for {s}: {t}; cache invalidated and pieces refill", .{ rel, err });
                        return;
                    }
                } else {
                    // Reader holds `xfer`: wipe `bits` in place instead of swapping/freeing
                    // the slice being read (next idle reconcile resizes).
                    @memset(file.bits.bytes, 0);
                    file.markInvalidatedUnderXfer();
                    file.size = end;
                    file.writes += 1;
                    self.clearHashes(file);
                    truncateCacheFd(file, end);
                    _ = self.saveBits(file, false);
                }
            }
            file.touch(now_sec);
            // Adopt newer/unknown own-write identity (ignores older same-ino NFS lag).
            recordWriteOriginIdLocked(file, origin_id);
            file.write_seq += 1;
            if (!self.shouldCopyWriteLocked(file, off, data.len)) {
                _ = self.finishUncachedWriteLocked(file, off, data.len);
                return;
            }
            pre_writes = file.writes;
            if (!file.xferBusy()) pre_cfd = self.openCacheUnlocked(file);
        }

        _ = self.copyIntoCacheLocked(file, off, data, pre_cfd, pre_writes);
    }

    /// Caller holds `file.mu`. True if `[off, off+data_len)` must touch `cache_fd`
    /// (fully covers >=1 piece or overlaps a marked piece); sub-piece writes on
    /// unmarked pieces skip dead local NVMe writes.
    fn shouldCopyWriteLocked(self: *const Store, file: *const Cached, off: u64, data_len: usize) bool {
        const cov = piece.fullCover(.{ .off = off, .len = data_len }, self.piece_size);
        if (cov.start < cov.end) return true;
        const span = piece.cover(.{ .off = off, .len = data_len }, file.size, self.piece_size);
        var i = span.start;
        while (i < span.end) : (i += 1) {
            if (file.bits.get(i)) return true;
        }
        return false;
    }

    /// Caller holds exclusive `content_mu` + `file.mu`. Finishes a sub-piece write on
    /// unmarked pieces: bumps `writes`, drops overlapped digests, persists only if marks exist.
    fn finishUncachedWriteLocked(self: *Store, file: *Cached, off: u64, data_len: usize) bool {
        if (file.dead.load(.acquire)) return false;
        file.writes += 1;
        const span = piece.cover(.{ .off = off, .len = data_len }, file.size, self.piece_size);
        var i = span.start;
        while (i < span.end) : (i += 1) {
            if (file.hashes.remove(i)) file.markManifestDirty();
        }
        if (file.bits.lastSet() != null) _ = self.saveBits(file, false);
        return true;
    }

    /// True when `file` (under `file.mu`) already reflects this exact write with
    /// unchanged `writes`/`bits_gen` since recording, so a FUSE replay is a no-op.
    fn writeReplayAppliedLocked(file: *Cached, end: u64, size: u64, off: u64, data: []const u8, origin_id: OriginId) bool {
        if (!file.write_applied or file.dead.load(.acquire)) return false;
        if (file.write_applied_end != end or file.write_applied_size != size or file.size != size) return false;
        if (off + @as(u64, @intCast(data.len)) != end) return false;
        if (file.writes != file.write_applied_writes or file.bits_gen != file.write_applied_bits_gen) return false;
        if (origin_id.known) {
            if (!origin_id.eql(file.write_applied_id)) return false;
        } else if (file.write_applied_id.known) {
            return false;
        }
        var d: [piece.digest_len]u8 = undefined;
        piece.digest(data, &d);
        return std.mem.eql(u8, &d, &file.write_applied_digest);
    }

    /// Stamps the just-applied span under `file.mu` for write-replay convergence.
    fn recordWriteAppliedLocked(file: *Cached, end: u64, size: u64, data: []const u8, origin_id: OriginId) void {
        file.write_applied = true;
        file.write_applied_end = end;
        file.write_applied_size = size;
        file.write_applied_id = origin_id;
        piece.digest(data, &file.write_applied_digest);
        file.write_applied_writes = file.writes;
        file.write_applied_bits_gen = file.bits_gen;
        file.write_applied_seq = file.write_seq;
    }

    /// Records post-write `origin_id` under `file.mu` without wiping marks (ignores older same-ino lag).
    fn recordWriteOriginIdLocked(file: *Cached, id: OriginId) void {
        // Local pwrite cannot change `st_ino`; never overwrite a different known inode without wiping.
        if (id.known and (!file.origin_id.known or (file.origin_id.ino == id.ino and OriginId.contentChanged(file.origin_id, id))))
            file.origin_id = id;
    }

    /// Copies a landed origin write into `cache_fd` and marks fully spanned pieces
    /// (identical-hash retries on already-marked pieces skip bumping `writes`/sidecar).
    /// Returns false if copy/mark failed, clearing overlapping marks so readers refill
    /// from origin. Never truncates `cache_fd` (pwrite extends on its own; `ftruncate`
    /// could cut concurrent appends). Skips pwrite while `xferBusy()` (to avoid mixing
    /// bytes into active sendfile/pread), keeping identical-hash retries as no-ops and
    /// unmarking anything else.
    pub fn copyIntoCache(self: *Store, file: *Cached, off: u64, data: []const u8) bool {
        self.lockContent(file);
        defer self.unlockContent(file);
        var pre_cfd: ?i32 = null;
        var pre_writes: u64 = 0;
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            if (!self.shouldCopyWriteLocked(file, off, data.len)) {
                return self.finishUncachedWriteLocked(file, off, data.len);
            }
            pre_writes = file.writes;
            if (!file.xferBusy()) pre_cfd = self.openCacheUnlocked(file);
        }
        return self.copyIntoCacheLocked(file, off, data, pre_cfd, pre_writes);
    }

    /// Caller holds exclusive `content_mu`, NOT `file.mu`. Reuses `pre_cfd` and checks
    /// `file.writes == pre_writes` on re-lock so `distrust`'s OOM fallback stays intact.
    pub fn copyIntoCacheLocked(self: *Store, file: *Cached, off: u64, data: []const u8, pre_cfd: ?i32, pre_writes: u64) bool {
        const busy = file.xferBusy();
        var copied = false;
        if (!busy) {
            const cfd = pre_cfd orelse self.openCache(file);
            if (cfd < 0) {
                std.log.warn("cache fill skipped for {s} (errno {d}); reads fall back to origin", .{ file.rel, -cfd });
            } else {
                const w = sys.pwriteAll(cfd, data, off);
                if (w != @as(isize, @intCast(data.len))) {
                    std.log.warn("cache fill failed for {s} (errno {d}); reads fall back to origin", .{ file.rel, -w });
                } else {
                    sys.fadviseDontneed(cfd, off, data.len);
                    copied = true;
                }
            }
        }
        // Update bits, `writes`, and sidecar under `file.mu`; bump `writes` even on copy
        // failure since origin already has new bytes (prevents stale peer fills).
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Dead entry (raced `forget`): never mark or recreate a sidecar.
        if (file.dead.load(.acquire)) return false;
        // `distrust` OOM fallback bumped `writes` during pwrite: do not mark/save stale bits.
        if (file.writes != pre_writes) copied = false;
        const cov = piece.fullCover(.{ .off = off, .len = data.len }, self.piece_size);
        // Identical-content retry fast path: if `[off, off+data.len)` aligns to already-
        // marked full pieces whose digests match `data`, return true without bumping
        // `writes` or rewriting sidecar (avoids aborting unrelated fills; works even if
        // `xfer` skipped pwrite). Partial writes and changed digests fall through.
        var hash_start = cov.start;
        var first_hash: ?[piece.digest_len]u8 = null;
        if (cov.start < cov.end and
            piece.offset(cov.start, self.piece_size) == off and
            piece.offset(cov.end, self.piece_size) - off == data.len)
        {
            if (file.bits.allSet(cov.start, cov.end)) {
                while (hash_start < cov.end) : (hash_start += 1) {
                    const in_data = piece.offset(hash_start, self.piece_size) - off;
                    var h: [piece.digest_len]u8 = undefined;
                    piece.digest(data[@intCast(in_data)..][0..self.piece_size], &h);
                    if (file.hashes.get(hash_start)) |old| {
                        if (std.mem.eql(u8, &h, &old)) continue;
                    }
                    first_hash = h;
                    break;
                }
                if (hash_start == cov.end) return true;
            }
        }
        var bits_changed = false;
        if (copied) {
            file.writes += 1;
            // Hash fully-covered pieces directly from `data`; drop stale digests on
            // partially-covered boundary pieces.
            const span = piece.cover(.{ .off = off, .len = data.len }, file.size, self.piece_size);
            var i = hash_start;
            while (i < cov.end) : (i += 1) {
                file.bits.set(i);
                file.cull_empty.store(false, .release);
                bits_changed = true;
                var h: [piece.digest_len]u8 = undefined;
                if (first_hash) |saved| {
                    h = saved;
                    first_hash = null;
                } else {
                    const in_data = piece.offset(i, self.piece_size) - off;
                    piece.digest(data[@intCast(in_data)..][0..self.piece_size], &h);
                }
                file.hashes.put(self.gpa, i, h) catch |err| {
                    std.log.warn("cannot record trusted hash for {s} piece {d} ({t}); piece verifies by refill", .{ file.rel, i, err });
                };
                file.markManifestDirty();
            }
            i = span.start;
            while (i < @min(span.end, cov.start)) : (i += 1) {
                if (file.hashes.remove(i)) file.markManifestDirty();
            }
            i = @max(span.start, cov.end);
            while (i < span.end) : (i += 1) {
                if (file.hashes.remove(i)) file.markManifestDirty();
            }
        } else {
            // Copy skipped/failed: bump `writes` and clear overlapped marks/digests so readers/peers refill.
            file.writes += 1;
            const overlap = piece.cover(.{ .off = off, .len = data.len }, file.size, self.piece_size);
            var i = overlap.start;
            while (i < overlap.end) : (i += 1) {
                if (file.bits.get(i)) {
                    file.bits.clear(i);
                    bits_changed = true;
                }
                // Drop pre-write digest; refill records the new one.
                if (file.hashes.remove(i)) file.markManifestDirty();
            }
            if (bits_changed) file.markInvalidatedUnderXfer();
        }
        // Skip writing an all-zero sidecar when no bit changed (sub-piece ingests);
        // save whenever any bit changed or remains set so `size`/`origin_id` stays durable.
        if (bits_changed or file.bits.lastSet() != null) _ = self.saveBits(file, false);
        return copied;
    }

    /// Cache filesystem free %, or null on `statfs` error (never silently treated as 100%).
    pub fn freePercentChecked(self: *const Store) ?u32 {
        var vs: c.struct_statfs = undefined;
        var z: [c.PATH_MAX]u8 = undefined;
        const p = sys.toZ(&z, self.cache) catch return null;
        if (sys.statfsPath(p, &vs) != 0) return null;
        return cull.freePercent(sys.fsCount(vs.f_bavail), sys.fsCount(vs.f_blocks));
    }

    test "freePercentChecked is non-null on a real cache and null on a missing one" {
        // Missing cache path must yield null (suspending culling in `cullLoop`), never 100%.
        const gpa = std.testing.allocator;
        var ob: [128]u8 = undefined;
        var cb: [128]u8 = undefined;
        const origin_d = try sys.scratchDir(&ob, "modelfs-o-freepct");
        defer sys.deleteTree(std.testing.io, origin_d);
        const cache_d = try sys.scratchDir(&cb, "modelfs-c-freepct");
        defer sys.deleteTree(std.testing.io, cache_d);
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        const pct = st.freePercentChecked() orelse return error.TestUnexpectedResult;
        try std.testing.expect(pct <= 100);
        var mb: [256]u8 = undefined;
        const missing = try std.mem.print(&mb, "{s}/no-such-cache-dir", .{cache_d});
        var bad = Store.init(gpa, std.testing.io, origin_d, missing, 16);
        defer bad.deinit();
        try std.testing.expect(bad.freePercentChecked() == null);
    }

    /// Hole-punches piece `idx` if cullable at monotonic `now_sec` (caller-supplied for
    /// deterministic tests); holds `content_mu -> file.mu` so `copyIntoCache` cannot mark a hole.
    pub fn punchPiece(self: *Store, file: *Cached, idx: u32, now_sec: i64) bool {
        // Lock order `content_mu -> file.mu` prevents punching between `copyIntoCache`'s pwrite and mark.
        self.lockContent(file);
        defer self.unlockContent(file);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Revalidate recency under `file.mu` in case a read/fill/transfer started since `cullBatch` sampled it.
        if (now_sec -| file.last_access.load(.monotonic) < recency_secs) return false;
        if (self.pinExists(file.rel)) return false;
        // Skip pieces with an in-flight fill claim.
        if (file.filling.contains(idx)) return false;
        // Skip while any peer send or FUSE read holds `xfer` (would serve hole zeros).
        if (file.xferBusy()) return false;
        if (!file.bits.get(idx)) return false;
        const fd = if (file.cache_fd >= 0) file.cache_fd else self.openCacheUnlocked(file);
        if (fd < 0) {
            std.log.warn("piece punch skipped for {s} piece {d} (cache open errno {d}); piece stays cached", .{ file.rel, idx, -fd });
            return false;
        }
        const off = piece.offset(idx, self.piece_size);
        const ln = piece.len(file.size, idx, self.piece_size);
        // Write-ahead durability: fsync cleared sidecar (`durable = true`) BEFORE punching
        // so crashes never leave a sidecar claiming filled over hole zeros (cleared bits
        // over intact bytes merely refill).
        file.bits.clear(idx);
        if (!self.saveBits(file, true)) {
            // The on-disk sidecar still says filled; keep bytes and mark.
            file.bits.set(idx);
            _ = self.saveBits(file, false);
            return false;
        }
        // Recheck `xfer` after `fsync`: a warm read starting during `saveBits` would read
        // a newly punched hole; defer the punch to the next cull round.
        if (file.xferBusy()) {
            file.bits.set(idx);
            _ = self.saveBits(file, false);
            return false;
        }
        const punched = sys.punchHole(fd, off, ln);
        if (punched != 0) {
            // Punch failed (bytes intact): restore mark in memory and on disk.
            std.log.warn("piece punch failed for {s} piece {d} (errno {d}); mark restored", .{ file.rel, idx, -punched });
            file.bits.set(idx);
            _ = self.saveBits(file, false);
            return false;
        }
        // Counted in stats (not per-piece logged) to avoid flooding the journal during sustained culling.
        if (file.filling.count() == 0 and file.bits.lastSet() == null)
            file.cull_empty.store(true, .release);
        _ = self.stats.pieces_culled.fetchAdd(1, .monotonic);
        return true;
    }

    /// Max pieces punched per durable sidecar `fsync` in `punchPieces` and `punchDiskBatch`.
    const punch_batch_cap: u32 = 16;

    /// Punches up to `min(max_punches, punch_batch_cap)` unpinned pieces under one
    /// `lockContent` + `file.mu` window with a single durable sidecar `fsync` and
    /// coalesced `fallocate(PUNCH_HOLE)` syscalls; restores marks on punch error or `xfer` race.
    fn punchPieces(self: *Store, file: *Cached, max_punches: u32, now_sec: i64) u32 {
        if (max_punches == 0) return 0;
        self.lockContent(file);
        defer self.unlockContent(file);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (now_sec -| file.last_access.load(.monotonic) < recency_secs) return 0;
        if (file.bits.lastSet() == null) {
            if (file.filling.count() == 0) file.cull_empty.store(true, .release);
            return 0;
        }
        if (self.pinExists(file.rel)) return 0;
        if (file.xferBusy()) return 0;

        var picked: [punch_batch_cap]u32 = undefined;
        var n_pick: usize = 0;
        const cap: usize = @min(max_punches, punch_batch_cap);
        while (n_pick < cap) {
            const idx = file.bits.lastSet() orelse break;
            if (file.filling.contains(idx)) break;
            file.bits.clear(idx);
            picked[n_pick] = idx;
            n_pick += 1;
        }
        if (n_pick == 0) return 0;

        const fd = if (file.cache_fd >= 0) file.cache_fd else self.openCacheUnlocked(file);
        if (fd < 0) {
            for (picked[0..n_pick]) |idx| file.bits.set(idx);
            std.log.warn("piece punch skipped for {s} piece {d} (cache open errno {d}); piece stays cached", .{ file.rel, picked[0], -fd });
            return 0;
        }
        if (!self.saveBits(file, true)) {
            for (picked[0..n_pick]) |idx| file.bits.set(idx);
            _ = self.saveBits(file, false);
            return 0;
        }
        if (file.xferBusy()) {
            for (picked[0..n_pick]) |idx| file.bits.set(idx);
            _ = self.saveBits(file, false);
            return 0;
        }

        // `picked` is strictly descending; coalesce contiguous runs into single `punchHole` calls.
        var punched_count: u32 = 0;
        var any_restored = false;
        var run_start: usize = 0;
        while (run_start < n_pick) {
            var run_end = run_start + 1;
            while (run_end < n_pick and picked[run_end - 1] == picked[run_end] + 1) : (run_end += 1) {}
            const lo = picked[run_end - 1];
            const hi = picked[run_start];
            const off = piece.offset(lo, self.piece_size);
            const end_off = piece.offset(hi, self.piece_size) + @as(u64, piece.len(file.size, hi, self.piece_size));
            const ln = end_off - off;
            const rc = sys.punchHole(fd, off, ln);
            if (rc != 0) {
                std.log.warn("piece punch failed for {s} piece {d} (errno {d}); mark restored", .{ file.rel, hi, -rc });
                for (picked[run_start..run_end]) |idx| file.bits.set(idx);
                any_restored = true;
            } else {
                punched_count += @intCast(run_end - run_start);
            }
            run_start = run_end;
        }
        if (any_restored) {
            _ = self.saveBits(file, false);
        } else if (file.filling.count() == 0 and file.bits.lastSet() == null) {
            file.cull_empty.store(true, .release);
        }
        if (punched_count > 0) _ = self.stats.pieces_culled.fetchAdd(punched_count, .monotonic);
        return punched_count;
    }

    /// Caller holds `file.mu`. Truncates `cache_fd` to `new_size`, or sets `truncate_deferred`
    /// while `xferBusy()` (avoids punching holes under active sendfile/reads).
    pub fn truncateCacheFd(file: *Cached, new_size: u64) void {
        if (file.cache_fd < 0) {
            file.truncate_deferred = false;
            return;
        }
        if (file.xferBusy()) {
            file.truncate_deferred = true;
            return;
        }
        file.truncate_deferred = false;
        const tr = sys.ftruncate(file.cache_fd, new_size);
        if (tr != 0)
            std.log.warn("cache truncate failed for {s} (errno {d}); unmarked pieces refill", .{ file.rel, -tr });
    }

    /// Caller must hold file.mu.
    fn openCacheUnlocked(self: *Store, file: *Cached) i32 {
        // Forgotten entries never open/ftruncate `cache/data/<rel>` (a new file may own the name).
        if (file.dead.load(.acquire)) return -c.ENOENT;
        if (file.cache_fd >= 0) return file.cache_fd;
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = self.cacheDataPath(&buf, file.rel) catch return -c.ENAMETOOLONG;
        const parent = sys.parentOf(std.mem.span(p));
        // `O_NOFOLLOW` prevents symlink redirects on `O_RDWR|O_CREAT` + `ftruncate`;
        // lazy `mkdirAll` on ENOENT avoids mkdir walks on reopen.
        var fd = sys.open(p, c.O_RDWR | c.O_CREAT | c.O_NOFOLLOW, cache_data_mode);
        if (fd < 0 and sys.errno() == c.ENOENT) {
            const mrc = sys.mkdirAll(parent, cache_dir_mode);
            if (mrc != 0) return mrc;
            fd = sys.open(p, c.O_RDWR | c.O_CREAT | c.O_NOFOLLOW, cache_data_mode);
        }
        if (fd < 0) return sys.negErrno();
        // Tighten legacy 0644 files (`O_CREAT` ignores mode on existing files);
        // fail closed (close + `-errno`) rather than caching bytes in a file whose
        // documented 0600 mode was not actually enforced.
        if (c.fchmod(fd, cache_data_mode) != 0) {
            const e = sys.negErrno();
            sys.close(fd);
            return e;
        }
        if (sys.ftruncate(fd, file.size) != 0) {
            const e = sys.negErrno();
            sys.close(fd);
            return e;
        }
        file.cache_fd = fd;
        file.truncate_deferred = false;
        return fd;
    }

    /// Read-only `O_NOFOLLOW|O_NONBLOCK` open of `cache/data/<rel>` for `cmdVerify` (no create/truncate).
    pub fn openCacheReadOnly(self: *const Store, rel: []const u8) i32 {
        var buf: [c.PATH_MAX]u8 = undefined;
        const p = self.cacheDataPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const fd = sys.open(p, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) return sys.negErrno();
        return fd;
    }

    /// Bounded LRU sample size per `cullMemBatch` page (large enough to look past
    /// pinned/empty entries without O(files) pins/sorting).
    const idle_sample_cap: usize = 32;

    const IdleCand = struct { f: *Cached, at: i64 };

    fn idleOlder(at: i64, rel: []const u8, b: IdleCand) bool {
        if (at != b.at) return at < b.at;
        return std.mem.order(u8, rel, b.f.rel) == .lt;
    }

    /// Inserts an idle entry into oldest-first `cands`, evicting the youngest when full;
    /// returns true if kept (pin retained), false if rejected (caller drops pin).
    fn considerIdle(cands: *[idle_sample_cap]IdleCand, count: *usize, f: *Cached, at: i64) bool {
        const slot = if (count.* < idle_sample_cap) blk: {
            const s = count.*;
            count.* += 1;
            break :blk s;
        } else blk: {
            if (!idleOlder(at, f.rel, cands[idle_sample_cap - 1])) return false;
            const evicted = cands[idle_sample_cap - 1].f;
            _ = evicted.refs.fetchSub(1, .monotonic);
            break :blk idle_sample_cap - 1;
        };
        cands[slot] = .{ .f = f, .at = at };
        var i = slot;
        while (i > 0 and idleOlder(cands[i].at, cands[i].f.rel, cands[i - 1])) {
            std.mem.swap(IdleCand, &cands[i], &cands[i - 1]);
            i -= 1;
        }
        return true;
    }

    /// Punch one LRU unpinned piece. Returns false if nothing to cull.
    /// `now_sec` is the caller's monotonic instant (see punchPiece).
    pub fn cullOne(self: *Store, now_sec: i64) bool {
        if (self.cullMemBatch(now_sec, 1) > 0) return true;
        return self.cullOneOnDisk(now_sec);
    }

    /// Punches up to `max_punches` LRU unpinned pieces across in-memory entries then
    /// at most one `walkData` disk scan; returns pieces punched.
    pub fn cullBatch(self: *Store, now_sec: i64, max_punches: u32) u32 {
        if (max_punches == 0) return 0;
        var done = self.cullMemBatch(now_sec, max_punches);
        if (done < max_punches) {
            done += self.cullDiskBatch(now_sec, max_punches - done);
        }
        return done;
    }

    fn cullMemBatch(self: *Store, now_sec: i64, max_punches: u32) u32 {
        // Paginate `idle_sample_cap` windows ordered by `(last_access, rel)` so pinned
        // or empty entries do not stall in-memory culling into full `walkData` scans.
        var done: u32 = 0;
        var has_cursor = false;
        var cursor_at: i64 = 0;
        var cursor_rel_buf: [c.PATH_MAX]u8 = undefined;
        var cursor_rel_len: usize = 0;

        while (done < max_punches) {
            var cands: [idle_sample_cap]IdleCand = undefined;
            var n: usize = 0;
            // Phase 1 under `store.mu` (memory-only): sample and pin idle candidates.
            self.mu.lockUncancelable(self.io);
            var it = self.files.iterator();
            while (it.next()) |e| {
                const f = e.value_ptr.*;
                if (f.cull_empty.load(.acquire)) continue;
                const at = f.last_access.load(.monotonic);
                if (now_sec -| at < recency_secs) continue;
                if (has_cursor and !idleOlder(cursor_at, cursor_rel_buf[0..cursor_rel_len], .{ .f = f, .at = at })) continue;
                if (n == idle_sample_cap and !idleOlder(at, f.rel, cands[idle_sample_cap - 1])) continue;
                _ = f.refs.fetchAdd(1, .monotonic);
                if (!considerIdle(&cands, &n, f, at))
                    _ = f.refs.fetchSub(1, .monotonic);
            }
            self.mu.unlock(self.io);
            if (n == 0) break;

            // Save tail cursor before dropping refs so the next page starts strictly past it.
            const full_page = n == idle_sample_cap;
            var next_cursor_ok = false;
            if (full_page and cands[n - 1].f.rel.len <= cursor_rel_buf.len) {
                cursor_at = cands[n - 1].at;
                cursor_rel_len = cands[n - 1].f.rel.len;
                @memcpy(cursor_rel_buf[0..cursor_rel_len], cands[n - 1].f.rel);
                next_cursor_ok = true;
            }

            // Phase 2 unlocked (LRU first): `punchPieces` revalidates under `content_mu -> file.mu`.
            {
                defer for (cands[0..n]) |cd| self.releaseFile(cd.f);
                for (cands[0..n]) |cd| {
                    if (done >= max_punches) break;
                    if (self.pinExists(cd.f.rel)) continue;
                    while (done < max_punches) {
                        const want = @min(max_punches - done, punch_batch_cap);
                        const got = self.punchPieces(cd.f, want, now_sec);
                        done += got;
                        if (got < want) break;
                    }
                }
            }
            if (!full_page or !next_cursor_ok) break;
            has_cursor = true;
        }
        return done;
    }

    /// One disk-only cull candidate sampled by walkData.
    const DiskVictim = struct {
        rel: [c.PATH_MAX]u8,
        len: usize,
        at: i64,
        at_nsec: i64,
    };

    /// Disk-only victims sampled per `walkData` scan to amortize readdir+lstat cost.
    const walk_sample_cap: usize = 8;

    fn cullOneOnDisk(self: *Store, now_sec: i64) bool {
        var data: [c.PATH_MAX]u8 = undefined;
        const root = sys.joinZ(&data, self.cache, "data") catch {
            // Warn once per round on PATH_MAX rather than silently reporting no victims.
            std.log.warn("disk cull skipped; cache data path for {s} does not fit; bytes stay cached", .{proto.displayName(self.cache)});
            return false;
        };
        var victims: [walk_sample_cap]DiskVictim = undefined;
        var count: usize = 0;
        self.walkData(std.mem.span(root), "", &victims, &count, 0);
        // Oldest first; `punchPiece`/`punchDisk` revalidate pin, fills, and bits under lock.
        var punched = false;
        for (victims[0..count]) |*v| {
            const rel = v.rel[0..v.len];
            const live = self.lookupRef(rel) orelse {
                punched = self.punchDisk(rel) or punched;
                continue;
            };
            defer self.releaseFile(live);
            live.mu.lockUncancelable(self.io);
            const idx = live.bits.lastSet();
            live.mu.unlock(self.io);
            if (idx) |i| punched = self.punchPiece(live, i, now_sec) or punched;
        }
        return punched;
    }

    fn cullDiskBatch(self: *Store, now_sec: i64, max_punches: u32) u32 {
        var data: [c.PATH_MAX]u8 = undefined;
        const root = sys.joinZ(&data, self.cache, "data") catch {
            std.log.warn("disk cull skipped; cache data path for {s} does not fit; bytes stay cached", .{proto.displayName(self.cache)});
            return 0;
        };
        var victims: [walk_sample_cap]DiskVictim = undefined;
        var count: usize = 0;
        self.walkData(std.mem.span(root), "", &victims, &count, 0);
        var done: u32 = 0;
        for (victims[0..count]) |*v| {
            if (done >= max_punches) break;
            const rel = v.rel[0..v.len];
            if (self.lookupRef(rel)) |live| {
                defer self.releaseFile(live);
                while (done < max_punches) {
                    const want = @min(max_punches - done, punch_batch_cap);
                    const got = self.punchPieces(live, want, now_sec);
                    done += got;
                    if (got < want) break;
                }
            } else {
                // Batched disk punch: up to remaining budget in one fsync (or full extent for unclaimed orphans).
                done += self.punchDiskBatch(rel, max_punches - done);
            }
        }
        return done;
    }

    /// Total LRU order for disk victims: `ctime` ascending (immune to backward mtime
    /// clock steps), then shorter `rel`, then lexicographic `rel` (eliminates readdir
    /// order dependence).
    fn victimOlder(at: i64, at_nsec: i64, len: usize, rel: []const u8, v: *const DiskVictim) bool {
        if (at != v.at) return at < v.at;
        if (at_nsec != v.at_nsec) return at_nsec < v.at_nsec;
        if (len != v.len) return len < v.len;
        return std.mem.order(u8, rel, v.rel[0..v.len]) == .lt;
    }

    /// Inserts candidate into oldest-first `victims`, evicting youngest when full and
    /// shifting only live `rel` prefixes (not full `PATH_MAX` structs).
    fn considerVictim(victims: *[walk_sample_cap]DiskVictim, count: *usize, nrel: []const u8, at: i64, at_nsec: i64) void {
        const slot = if (count.* < walk_sample_cap) blk: {
            const s = count.*;
            count.* += 1;
            break :blk s;
        } else blk: {
            if (!victimOlder(at, at_nsec, nrel.len, nrel, &victims[walk_sample_cap - 1])) return;
            break :blk walk_sample_cap - 1;
        };
        var pos: usize = slot;
        while (pos > 0 and victimOlder(at, at_nsec, nrel.len, nrel, &victims[pos - 1])) : (pos -= 1) {}
        var i: usize = slot;
        while (i > pos) : (i -= 1) {
            const src = &victims[i - 1];
            const dst = &victims[i];
            dst.at = src.at;
            dst.at_nsec = src.at_nsec;
            dst.len = src.len;
            @memcpy(dst.rel[0..src.len], src.rel[0..src.len]);
        }
        const v = &victims[pos];
        v.at = at;
        v.at_nsec = at_nsec;
        v.len = nrel.len;
        @memcpy(v.rel[0..nrel.len], nrel);
    }

    /// Max nesting depth for `walkData`. Entries use `lstat` (no symlink follow) so
    /// planted cache symlinks can neither be descended into nor punched outside cache.
    const walk_max_depth: u32 = 64;

    fn walkData(self: *Store, dir_path: []const u8, rel: []const u8, victims: *[walk_sample_cap]DiskVictim, count: *usize, depth: u32) void {
        if (depth >= walk_max_depth) return;
        var z: [c.PATH_MAX]u8 = undefined;
        const dz = sys.toZ(&z, dir_path) catch return;
        // `O_NOFOLLOW` closes the lstat->opendir symlink-swap TOCTOU window.
        const dir = sys.opendirNoFollow(dz) orelse return;
        defer sys.closedir(dir);
        while (sys.readdir(dir)) |ent| {
            const name = sys.dirName(ent);
            // Skip only `.` and `..`; leading-dot user paths (`relOk`) occupy cache blocks
            // and must remain visible to disk culling (unlike lease walks).
            if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            // Reject control/invalid component names (matching FUSE `readdir`).
            if (!proto.relOk(name)) continue;
            var child: [c.PATH_MAX]u8 = undefined;
            const cp = sys.joinZ(&child, dir_path, name) catch continue;
            var st: c.struct_stat = undefined;
            if (sys.lstatPath(cp, &st) != 0) continue;
            var nrel_buf: [c.PATH_MAX]u8 = undefined;
            const nrel_z = if (rel.len == 0)
                sys.toZ(&nrel_buf, name) catch continue
            else
                sys.joinZ(&nrel_buf, rel, name) catch continue;
            const nrel = std.mem.span(nrel_z);
            if ((st.st_mode & c.S_IFMT) == c.S_IFDIR) {
                self.walkData(std.mem.span(cp), nrel, victims, count, depth + 1);
                continue;
            }
            if ((st.st_mode & c.S_IFMT) != c.S_IFREG) continue;
            if (st.st_blocks == 0) continue;
            // Prune against worst sampled victim before taking `store.mu` or `pinExists` stat.
            if (count.* == walk_sample_cap and
                !victimOlder(st.st_ctim.tv_sec, @intCast(st.st_ctim.tv_nsec), nrel.len, nrel, &victims[walk_sample_cap - 1])) continue;
            self.mu.lockUncancelable(self.io);
            const in_mem = self.files.contains(nrel);
            self.mu.unlock(self.io);
            if (in_mem) continue;
            if (self.pinExists(nrel)) continue;
            considerVictim(victims, count, nrel, st.st_ctim.tv_sec, @intCast(st.st_ctim.tv_nsec));
        }
    }

    fn punchDisk(self: *Store, rel: []const u8) bool {
        return self.punchDiskBatch(rel, 1) > 0;
    }

    /// Punches up to `min(max_punches, 16)` pieces from an on-disk victim with one
    /// open/fstat/`loadBits`, one durable sidecar fsync, and coalesced `punchHole` calls
    /// (unclaimed empty sidecars delegate full-extent punch to `punchDiskUnclaimed`).
    fn punchDiskBatch(self: *Store, rel: []const u8, max_punches: u32) u32 {
        if (max_punches == 0) return 0;
        if (self.pinExists(rel)) return 0;
        // Sample `purge_epoch` before opening `cache/data/<rel>` so a concurrent `forget`/
        // `reapIdle` cannot let `punchDiskUnclaimed` resurrect a deleted sidecar.
        const epoch0 = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.files.contains(rel) or self.disk_ops.contains(rel)) return 0;
            break :blk self.purgeEpochLocked(rel);
        };
        var dbuf: [c.PATH_MAX]u8 = undefined;
        const dp = self.cacheDataPath(&dbuf, rel) catch {
            std.log.warn("disk punch skipped for {s}; cache path does not fit; bytes stay cached", .{rel});
            return 0;
        };
        const fd = sys.open(dp, c.O_RDWR | c.O_NOFOLLOW, 0);
        if (fd < 0) {
            const e = sys.errno();
            if (e != c.ENOENT)
                std.log.warn("disk punch skipped for {s} (errno {d}); bytes stay cached", .{ rel, e });
            return 0;
        }
        defer sys.close(fd);
        var st: c.struct_stat = undefined;
        if (sys.fstat(fd, &st) != 0) {
            std.log.warn("disk punch skipped for {s} (fstat errno {d}); bytes stay cached", .{ rel, sys.errno() });
            return 0;
        }
        const size = sys.sizeFromStat(st.st_size) orelse {
            std.log.warn("disk punch skipped for {s}; data file size unusable; bytes stay cached", .{rel});
            return 0;
        };
        var loaded = self.loadBits(rel, size, OriginId{}) catch |err| {
            std.log.warn("cannot load piece sidecar for {s} ({t}); piece stays cached", .{ rel, err });
            return 0;
        };
        defer loaded.bits.deinit(self.gpa);
        const first_idx = loaded.bits.lastSet() orelse
            return if (self.punchDiskUnclaimed(rel, fd, size, loaded.bits, epoch0)) 1 else 0;

        var picked: [punch_batch_cap]u32 = undefined;
        var n_pick: usize = 0;
        const cap: usize = @min(max_punches, punch_batch_cap);
        loaded.bits.clear(first_idx);
        picked[n_pick] = first_idx;
        n_pick += 1;
        while (n_pick < cap) {
            const idx = loaded.bits.lastSet() orelse break;
            loaded.bits.clear(idx);
            picked[n_pick] = idx;
            n_pick += 1;
        }

        // Encode into 16 KiB stack buffer with heap fallback (like `saveBits`).
        const id_extra: usize = if (loaded.id.known) OriginId.encoded_len else 0;
        const need = loaded.bits.encodedLen() + id_extra;
        var stack: [16 * 1024]u8 = undefined;
        var heap: []u8 = &.{};
        defer if (heap.len != 0) self.gpa.free(heap);
        const blob_mem: []u8 = if (need <= stack.len) stack[0..need] else blk: {
            const h = self.gpa.alloc(u8, need) catch {
                std.log.warn("bitfield encode failed for {s}; piece {d} stays cached", .{ rel, first_idx });
                return 0;
            };
            heap = h;
            break :blk h;
        };
        const bits_blob = loaded.bits.encodeTo(self.piece_size, size, blob_mem) catch {
            std.log.warn("bitfield encode failed for {s}; piece {d} stays cached", .{ rel, first_idx });
            return 0;
        };
        if (loaded.id.known)
            _ = loaded.id.appendTo(blob_mem, bits_blob);
        const blob = blob_mem[0..need];
        var mbuf: [c.PATH_MAX]u8 = undefined;
        const mp = self.cacheMetaPath(&mbuf, rel) catch {
            std.log.warn("bitfield save skipped for {s}; cache path does not fit; piece {d} stays cached", .{ rel, first_idx });
            return 0;
        };
        // Claim `disk_ops` under `store.mu` so fsync/punch run unlocked while same-path
        // `getIdentified`/`forget`/`distrust` wait (preserving no-live-entry invariant).
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.files.contains(rel)) return 0;
            if (self.purgeEpochLocked(rel) != epoch0) return 0;
            if (self.disk_ops.contains(rel)) return 0;
            self.disk_ops.put(self.gpa, rel, {}) catch {
                // OOM claiming `disk_ops`: skip culling this victim and log the reason.
                std.log.warn("disk punch skipped for {s}; cannot claim disk-op ownership; bytes stay cached", .{proto.displayName(rel)});
                return 0;
            };
        }
        var mutated = false;
        defer {
            self.mu.lockUncancelable(self.io);
            _ = self.disk_ops.remove(rel);
            if (mutated) self.bumpPurgeEpochLocked(rel);
            self.disk_ops_cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }
        // Write-ahead (like `punchPiece`): durably persist cleared sidecar before punching.
        // `writeFileMakingParent` mirrors `punchDiskUnclaimed`/`saveBits` so a pruned
        // `meta/<subdir>` does not strand disk bytes on ENOENT forever.
        const w = writeFileMakingParent(mp, blob, true);
        if (w != 0) {
            std.log.warn("bitfield save failed for {s} (errno {d}); piece {d} stays cached", .{ rel, -w, first_idx });
            return 0;
        }
        mutated = true;

        var punched_count: u32 = 0;
        var run_start: usize = 0;
        while (run_start < n_pick) {
            var run_end = run_start + 1;
            while (run_end < n_pick and picked[run_end - 1] == picked[run_end] + 1) : (run_end += 1) {}
            const lo = picked[run_end - 1];
            const hi = picked[run_start];
            const off = piece.offset(lo, self.piece_size);
            const end_off = piece.offset(hi, self.piece_size) + @as(u64, piece.len(size, hi, self.piece_size));
            const ln = end_off - off;
            const rc = sys.punchHole(fd, off, ln);
            if (rc != 0) {
                std.log.warn("piece punch failed for {s} piece {d} (errno {d}); bytes stay until the next round", .{ rel, hi, -rc });
            } else {
                punched_count += @intCast(run_end - run_start);
            }
            run_start = run_end;
        }
        if (punched_count > 0) _ = self.stats.pieces_culled.fetchAdd(punched_count, .monotonic);
        return punched_count;
    }

    /// Reclaims a data file whose decoded sidecar is empty (missing sidecar, grid/size
    /// mismatch, or crash between durable clear and punch) by durably saving the empty
    /// sidecar under `disk_ops` + `purge_epoch` guard, then hole-punching the full extent
    /// so unclaimed orphans cannot pin watermarks forever.
    fn punchDiskUnclaimed(self: *Store, rel: []const u8, fd: c_int, size: u64, bits: piece.Bitfield, epoch0: u64) bool {
        if (size == 0) return false;
        const need = bits.encodedLen();
        const blob_mem = self.gpa.alloc(u8, need) catch {
            std.log.warn("bitfield encode failed for {s}; unclaimed bytes stay cached", .{rel});
            return false;
        };
        defer self.gpa.free(blob_mem);
        const blob = bits.encodeTo(self.piece_size, size, blob_mem) catch {
            std.log.warn("bitfield encode failed for {s}; unclaimed bytes stay cached", .{rel});
            return false;
        };
        var mbuf: [c.PATH_MAX]u8 = undefined;
        const mp = self.cacheMetaPath(&mbuf, rel) catch {
            std.log.warn("bitfield save skipped for {s}; cache path does not fit; unclaimed bytes stay cached", .{rel});
            return false;
        };
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.files.contains(rel)) return false;
            if (self.purgeEpochLocked(rel) != epoch0) return false;
            if (self.disk_ops.contains(rel)) return false;
            // OOM claiming `disk_ops`: skip culling this victim and log the reason
            // (matches the sibling `punchDiskCulled` path).
            self.disk_ops.put(self.gpa, rel, {}) catch {
                std.log.warn("unclaimed-byte punch skipped for {s}; cannot claim disk-op ownership; bytes stay cached", .{rel});
                return false;
            };
        }
        var mutated = false;
        defer {
            self.mu.lockUncancelable(self.io);
            _ = self.disk_ops.remove(rel);
            if (mutated) self.bumpPurgeEpochLocked(rel);
            self.disk_ops_cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }
        const w = writeFileMakingParent(mp, blob, true);
        if (w != 0) {
            std.log.warn("bitfield save failed for {s} (errno {d}); unclaimed bytes stay cached", .{ rel, -w });
            return false;
        }
        mutated = true;
        const punched = sys.punchHole(fd, 0, size);
        if (punched != 0) {
            // Durable cleared sidecar already landed; failed punch just defers space reclaim.
            std.log.warn("unclaimed-byte punch failed for {s} (errno {d}); bytes stay until the next round", .{ rel, -punched });
            return false;
        }
        _ = self.stats.pieces_culled.fetchAdd(1, .monotonic);
        return true;
    }
};

test "noteOriginIo edge-triggers infrastructure origin failures" {
    const gpa = std.testing.allocator;
    var st = Store.init(gpa, std.testing.io, "/unused", "/unused", 4096);
    defer st.deinit();

    // Expected-path warn/info stay off the runner's stderr like sibling tests.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Path-level errnos (ENOENT, EISDIR, ELOOP, EACCES) must not flip `origin_io_down`.
    st.noteOriginIo("gone.bin", -c.ENOENT, "stat");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    st.noteOriginIo("dir.bin", -c.EISDIR, "write");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    st.noteOriginIo("planted.bin", -c.ELOOP, "write");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    st.noteOriginIo("denied.bin", -c.EACCES, "write");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    st.noteOriginIo("full.bin", -c.ENOSPC, "write");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    try std.testing.expect(!Store.originIoOutage(c.ENOENT));
    try std.testing.expect(!Store.originIoOutage(c.ELOOP));
    try std.testing.expect(Store.originIoOutage(c.EIO));
    try std.testing.expect(Store.originIoOutage(c.ESTALE));
    try std.testing.expect(Store.originIoOutage(c.ETIMEDOUT));

    // Refusals use their own flag (`origin_refused`), distinct from `origin_io_down`.
    try std.testing.expect(Store.originRefused(c.ENOSPC));
    try std.testing.expect(Store.originRefused(c.EDQUOT));
    try std.testing.expect(Store.originRefused(c.EROFS));
    try std.testing.expect(Store.originRefused(c.EACCES));
    try std.testing.expect(Store.originRefused(c.EPERM));
    try std.testing.expect(!Store.originRefused(c.ENOENT));
    try std.testing.expect(!Store.originRefused(c.EISDIR));
    try std.testing.expect(!Store.originRefused(c.EIO));
    try std.testing.expect(st.origin_refused.load(.monotonic));
    st.noteOriginIo("full2.bin", -c.ENOSPC, "write");
    try std.testing.expect(st.origin_refused.load(.monotonic));
    st.noteOriginIo("ok.bin", 0, "write");
    try std.testing.expect(!st.origin_refused.load(.monotonic));
    // Outage failures never raise `origin_refused`.
    st.noteOriginIo("a.bin", -c.EIO, "stat");
    try std.testing.expect(!st.origin_refused.load(.monotonic));
    try std.testing.expect(st.origin_io_down.load(.monotonic));
    st.noteOriginIo("a.bin", 0, "stat");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));

    // Edge-triggered: first outage raises flag; subsequent ones stay quiet.
    st.noteOriginIo("a.bin", -c.EIO, "stat");
    try std.testing.expect(st.origin_io_down.load(.monotonic));
    st.noteOriginIo("b.bin", -c.ESTALE, "stat");
    try std.testing.expect(st.origin_io_down.load(.monotonic));
    st.noteOriginIo("c.bin", -c.ETIMEDOUT, "write");
    try std.testing.expect(st.origin_io_down.load(.monotonic));

    // The next success is the recovery edge: one info line, flag cleared.
    st.noteOriginIo("a.bin", 0, "stat");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
}

test "originPread and originPwrite raise and clear origin_io_down" {
    // Fill, peer `/have` stat, and write-through I/O must also drive `noteOriginIo`
    // (raising `origin_down` on EIO and clearing on success).
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-origio");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-origio");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const real_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/real.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(real_z, "model"));

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var rbuf: [8]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    // Path-level miss is not an outage: ENOENT must not raise the flag.
    try std.testing.expectEqual(-c.ENOENT, st.statOrigin("gone.bin", &stbuf));
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    try std.testing.expectEqual(-c.ENOENT, st.originPread("gone.bin", &rbuf, 0));
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    try std.testing.expectEqual(-c.ENOENT, st.originPwrite("gone.bin", rbuf[0..5], 0));
    try std.testing.expect(!st.origin_io_down.load(.monotonic));

    st.origin_io_down.store(true, .monotonic);
    try std.testing.expectEqual(@as(i32, 0), st.statOrigin("real.bin", &stbuf));
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    st.origin_io_down.store(true, .monotonic);
    try std.testing.expectEqual(@as(isize, 5), st.originPread("real.bin", rbuf[0..5], 0));
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
    st.origin_io_down.store(true, .monotonic);
    try std.testing.expectEqual(@as(isize, 5), st.originPwrite("real.bin", rbuf[0..5], 0));
    try std.testing.expect(!st.origin_io_down.load(.monotonic));
}

test "originPwriteStat writes and fstats the same open fd" {
    // Write-through sample comes from the `O_NOFOLLOW` fd just written, not a
    // by-path re-stat: one intermediates walk + open per write.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pwstat");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pwstat");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const real_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/real.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(real_z, "model"));

    var ost: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(isize, 5), st.originPwriteStat("real.bin", "hello", 0, &ost));
    try std.testing.expectEqual(@as(i64, 5), ost.st_size);
    var rb: [8]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 5), st.originPread("real.bin", rb[0..5], 0));
    try std.testing.expectEqualStrings("hello", rb[0..5]);

    try std.testing.expectEqual(-c.ENOENT, st.originPwriteStat("gone.bin", "hello", 0, &ost));
}

test "failed origin writes invalidate live and persisted cache trust" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "write-failure-origin");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "write-failure-cache");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const Fault = struct {
        fn partial(fd: c_int, data: []const u8, off: u64) isize {
            const n = sys.pwriteAll(fd, data[0..4], off);
            return if (n < 0) n else -c.ENOSPC;
        }

        fn close(fd: c_int) i32 {
            sys.close(fd);
            return -c.EIO;
        }
    };
    const rel = "model.bin";
    const old = "0123456789abcdef";
    const fresh = "abcdefghijklmnop";
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.originPath(&pbuf, rel);
    inline for (.{ false, true }) |partial| {
        for ([_]bool{ true, false }) |live| {
            try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, old));
            st.cacheFillIdentified(rel, 16, 0, old, .{}, 0);
            {
                const cached = st.lookupRef(rel) orelse return error.TestUnexpectedResult;
                defer st.releaseFile(cached);
                try std.testing.expect(cached.bits.get(0));
                try std.testing.expectEqual(@as(u32, 1), cached.hashes.count());
            }
            var mbuf: [c.PATH_MAX]u8 = undefined;
            var sb: c.struct_stat = undefined;
            const meta_z = try st.cacheMetaPath(&mbuf, rel);
            try std.testing.expectEqual(@as(i32, 0), sys.statPath(meta_z, &sb));
            if (!live) {
                st.deinit();
                st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
            }
            const rc = st.originPwriteWithIo(rel, fresh, 0, if (partial) Fault.partial else sys.pwriteAll, if (partial) sys.closeWrite else Fault.close);
            try std.testing.expectEqual(@as(isize, if (partial) -c.ENOSPC else -c.EIO), rc);
            if (st.lookupRef(rel)) |file| {
                defer st.releaseFile(file);
                try std.testing.expect(live);
                try std.testing.expect(file.bits.lastSet() == null);
                try std.testing.expectEqual(@as(u32, 0), file.hashes.count());
                try std.testing.expect(file.writes != 0);
            } else {
                try std.testing.expect(!live);
            }
            try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.statPath(meta_z, &sb));
            var out: [16]u8 = undefined;
            try std.testing.expectEqualStrings(if (partial) "abcd456789abcdef" else fresh, try sys.readFileBuf(&out, origin_z));
            const reloaded = try st.get(rel, 16, 0);
            defer st.releaseFile(reloaded);
            try std.testing.expect(reloaded.bits.lastSet() == null);
            st.forget(rel);
        }
    }
}

test "rangeFilled is true only when every covered piece is marked" {
    const gpa = std.testing.allocator;
    var bits = try piece.Bitfield.init(gpa, 4);
    defer bits.deinit(gpa);
    bits.set(0);
    bits.set(1);
    var rel = [_]u8{ 't', '.', 'b', 'i', 'n' };
    var file = Store.Cached{
        .rel = &rel,
        .size = 64,
        .bits = bits,
    };
    const ps: u32 = 16;
    try std.testing.expect(Store.rangeFilled(&file, .{ .off = 0, .len = 16 }, 64, ps));
    try std.testing.expect(Store.rangeFilled(&file, .{ .off = 0, .len = 32 }, 64, ps));
    try std.testing.expect(!Store.rangeFilled(&file, .{ .off = 0, .len = 33 }, 64, ps));
    try std.testing.expect(!Store.rangeFilled(&file, .{ .off = 32, .len = 16 }, 64, ps));
    try std.testing.expect(Store.rangeFilled(&file, .{ .off = 100, .len = 8 }, 64, ps));
    // Piece-size 1 past 4 GiB: `cover()` tail is empty (`indexAt` clamps); must not look filled.
    const tail_off: u64 = std.math.maxInt(u32);
    try std.testing.expect(!Store.rangeFilled(&file, .{ .off = tail_off, .len = 8 }, tail_off + 100, 1));
    try std.testing.expect(!Store.rangeFilled(&file, .{ .off = tail_off - 10, .len = 20 }, tail_off + 100, 1));
}

test "cacheFillIdentified grows entry preserving earlier piece marks" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-fill");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-fill");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Sequential 3-chunk ingest (piece_size=16) must retain earlier marks across growth
    // (regression: growing via `reconcile` wiped all prior marks).
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var w1: [16]u8 = undefined;
    @memset(&w1, 0xAA);
    // mf_create would have made the origin file before any write lands.
    var zbuf: [160]u8 = undefined;
    const fp = try std.mem.print(&zbuf, "{s}/app.bin", .{origin_d});
    var fbuf2: [160]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fbuf2, fp), ""));
    try std.testing.expectEqual(@as(isize, 16), st.originPwrite("app.bin", &w1, 0));
    st.cacheFillIdentified("app.bin", 16, 0, &w1, OriginId{}, sys.monoSec(std.testing.io));

    {
        const f = st.lookupRef("app.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 16), f.size);
        try std.testing.expectEqual(@as(u32, 1), f.bits.nbits);
        try std.testing.expect(f.bits.get(0));
        f.mu.unlock(std.testing.io);
    }

    var w2: [24]u8 = undefined;
    @memset(&w2, 0xBB);
    try std.testing.expectEqual(@as(isize, 24), st.originPwrite("app.bin", &w2, 16));
    st.cacheFillIdentified("app.bin", 40, 16, &w2, OriginId{}, sys.monoSec(std.testing.io));

    {
        const f = st.lookupRef("app.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 40), f.size);
        try std.testing.expectEqual(@as(u32, 3), f.bits.nbits);
        // pieces 0 and 1 fully written; piece 2 only half covered
        try std.testing.expect(f.bits.get(0));
        try std.testing.expect(f.bits.get(1));
        try std.testing.expect(!f.bits.get(2));
        f.mu.unlock(std.testing.io);
    }

    // A third append completes piece 2 without disturbing earlier marks.
    var w3: [8]u8 = undefined;
    @memset(&w3, 0xCC);
    try std.testing.expectEqual(@as(isize, 8), st.originPwrite("app.bin", &w3, 40));
    st.cacheFillIdentified("app.bin", 48, 40, &w3, OriginId{}, sys.monoSec(std.testing.io));

    {
        const f = st.lookupRef("app.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 48), f.size);
        // Piece 2 spans two appends (neither covers it fully via `fullCover`); stays unmarked.
        try std.testing.expectEqual(@as(u32, 2), f.bits.filled());
        f.mu.unlock(std.testing.io);
    }

    // Marked [0..32] serves from cache; unmarked sub-piece tail [32..48] hydrates from origin.
    var w2_piece: [16]u8 = undefined;
    @memset(&w2_piece, 0xBB);
    var rd: [32]u8 = undefined;
    const f = try st.get("app.bin", 48, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    const n = st.readCache(f, &rd, 0, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(@as(isize, 32), n);
    try std.testing.expectEqualSlices(u8, &w1, rd[0..16]);
    try std.testing.expectEqualSlices(u8, &w2_piece, rd[16..32]);
}

test "a fill claimed at the old short geometry cannot mark the widened piece" {
    // Grow interplay: a fill claimed at size 40 must not mark piece 2 after a concurrent
    // write-through grows to 48 (grow does not bump `writes` until `copyIntoCache`, so
    // `finishPiece` re-checks `piece.len` at mark time).
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-race-grow");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-race-grow");
    defer sys.deleteTree(std.testing.io, cache_d);

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var fb: [160]u8 = undefined;
    var zz: [160]u8 = undefined;
    const fp = try std.mem.print(&fb, "{s}/race.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zz, fp), ""));
    var body: [40]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = @truncate(i *% 7 + 3);
    try std.testing.expectEqual(@as(isize, 40), st.originPwrite("race.bin", &body, 0));

    const now = sys.monoSec(std.testing.io);
    const f = try st.get("race.bin", 40, now);
    defer st.releaseFile(f);

    // The hydration claims piece 2 at the 40-byte geometry: 8 bytes.
    try std.testing.expect((try st.beginFill(f, 2, now)) == .len);

    // Mid-fill, a write-through through the mount grows the file to 48.
    var tail: [8]u8 = undefined;
    @memset(&tail, 0xBB);
    try std.testing.expectEqual(@as(isize, 8), st.originPwrite("race.bin", &tail, 40));
    st.cacheFillIdentified("race.bin", 48, 40, &tail, OriginId{}, now);

    // Stale 8-byte completion must be dropped without writing `cache_fd` or marking.
    var short: [8]u8 = undefined;
    @memset(&short, 0xAA);
    var dig: [piece.digest_len]u8 = undefined;
    piece.digest(&short, &dig);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 2, &short, dig, now));
    try std.testing.expect(!f.bits.get(2));

    // Pin `finishPiece`'s length gate directly: only a matching-length fill marks.
    try std.testing.expect((try st.beginFill(f, 2, now)) == .len);
    _ = st.finishPiece(f, 2, true, 8, dig, now);
    try std.testing.expect(!f.bits.get(2));
    try std.testing.expect((try st.beginFill(f, 2, now)) == .len);
    _ = st.finishPiece(f, 2, true, 16, dig, now);
    try std.testing.expect(f.bits.get(2));
}

test "cacheFillIdentified grow drops a hydrated short tail's mark instead of widening it" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-grow");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-grow");
    defer sys.deleteTree(std.testing.io, cache_d);

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Growing past a hydrated short tail (piece 2 = [32,40)) with a write at [44,48)
    // must drop piece 2's mark so warm reads cannot serve hole zeros for [40,44).
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var fb: [160]u8 = undefined;
    var zz0: [160]u8 = undefined;
    const fp = try std.mem.print(&fb, "{s}/grow.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zz0, fp), ""));

    var w1: [40]u8 = undefined;
    @memset(&w1, 0xAA);
    try std.testing.expectEqual(@as(isize, 40), st.originPwrite("grow.bin", &w1, 0));
    st.cacheFillIdentified("grow.bin", 40, 0, &w1, OriginId{}, sys.monoSec(std.testing.io));

    {
        const f = st.lookupRef("grow.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        // Hydrate short tail piece 2 (8 bytes) with its digest.
        try std.testing.expect(!f.bits.get(2));
        f.bits.set(2);
        var h: [piece.digest_len]u8 = undefined;
        piece.digest(w1[32..40], &h);
        try f.hashes.put(st.gpa, 2, h);
        f.mu.unlock(std.testing.io);
    }

    // Co-writer appended [40,44); this node writes [44,48) with origin size == end.
    var w2: [4]u8 = undefined;
    @memset(&w2, 0xBB);
    try std.testing.expectEqual(@as(isize, 4), st.originPwrite("grow.bin", &w2, 44));
    st.cacheFillIdentified("grow.bin", 48, 44, &w2, OriginId{}, sys.monoSec(std.testing.io));

    {
        const f = st.lookupRef("grow.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        defer f.mu.unlock(std.testing.io);
        try std.testing.expectEqual(@as(u64, 48), f.size);
        // Earlier full pieces stay marked; widened piece 2 is unmarked ([40,44) not cached).
        try std.testing.expect(f.bits.get(0));
        try std.testing.expect(f.bits.get(1));
        try std.testing.expect(!f.bits.get(2));
        try std.testing.expect(!Store.rangeFilled(f, .{ .off = 32, .len = 16 }, f.size, st.piece_size));
        // The stale tail digest went with the mark.
        try std.testing.expect(!f.hashes.contains(2));
    }
}

test "cacheFillIdentified resets every mark when an external truncate shrinks the file" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-extshrink");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-extshrink");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Three aligned appends fill all three pieces of a 48-byte file.
    var chunk: [16]u8 = undefined;
    for (&chunk, 0..) |*b, i| b.* = @truncate(i *% 31 + 1);
    // mf_create would have made the origin file before any write lands.
    var fb: [160]u8 = undefined;
    var zz0: [160]u8 = undefined;
    const fp = try std.mem.print(&fb, "{s}/ext.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zz0, fp), ""));
    for ([_]u64{ 0, 16, 32 }) |off| {
        try std.testing.expectEqual(@as(isize, 16), st.originPwrite("ext.bin", &chunk, off));
        st.cacheFillIdentified("ext.bin", off + 16, off, &chunk, OriginId{}, sys.monoSec(std.testing.io));
    }
    {
        const f = st.lookupRef("ext.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u32, 3), f.bits.filled());
        f.mu.unlock(std.testing.io);
    }

    // External shrink to 32 + rewrite of piece 1 (`origin size == end`): must not retain
    // pre-shrink marks that could serve replaced or truncated bytes.
    {
        var zb: [160]u8 = undefined;
        const fd = sys.open(try sys.toZ(&zb, fp), c.O_WRONLY, 0);
        try std.testing.expect(fd >= 0);
        defer sys.close(fd);
        try std.testing.expectEqual(@as(i32, 0), sys.ftruncate(fd, 32));
        try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(fd, &chunk, 16));
    }
    st.cacheFillIdentified("ext.bin", 32, 16, &chunk, OriginId{}, sys.monoSec(std.testing.io));

    {
        const f = st.lookupRef("ext.bin").?;
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        // The entry reconciled down: piece 2 is gone with the grid...
        try std.testing.expectEqual(@as(u64, 32), f.size);
        try std.testing.expectEqual(@as(u32, 2), f.bits.nbits);
        try std.testing.expect(!f.bits.get(2));
        // Conservative reset (like `reconcile`): piece 0 clears too; only the new write's piece marks.
        try std.testing.expect(!f.bits.get(0));
        try std.testing.expect(f.bits.get(1));
        try std.testing.expectEqual(@as(u32, 1), f.bits.filled());
        f.mu.unlock(std.testing.io);
        // Live `cache_fd` is truncated to match (like `reconcile`).
        var post: c.struct_stat = undefined;
        try std.testing.expect(f.cache_fd >= 0);
        try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &post));
        try std.testing.expectEqual(@as(u64, 32), @as(u64, @intCast(post.st_size)));
    }

    // Persisted sidecar matches so a restart cannot resurrect pre-shrink marks.
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "ext.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var sidecar = try piece.Bitfield.decode(gpa, blob, st.piece_size, 32);
    defer sidecar.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 2), sidecar.nbits);
    try std.testing.expect(!sidecar.get(0));
    try std.testing.expect(sidecar.get(1));
}

test "get reconciles an externally shrunken origin by wiping marks and truncating the cache fd" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-getshrink");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-getshrink");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Warm 64-byte entry with pieces 0 and 3 cached, sidecar saved, and `cache_fd` opened.
    const f = try st.get("shrunk.bin", 64, sys.monoSec(std.testing.io));
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(0);
    f.bits.set(3);
    f.mu.unlock(std.testing.io);
    _ = st.saveBits(f, false);
    try std.testing.expect(st.openCache(f) >= 0);
    var pre: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &pre));
    try std.testing.expectEqual(@as(u64, 64), @as(u64, @intCast(pre.st_size)));

    // External shrink (64 -> 32): hit path `reconcile` must wipe bits, resize to 32,
    // and truncate `cache_fd` so no stale tail bytes survive.
    const f2 = try st.get("shrunk.bin", 32, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(f, f2);
    st.releaseFile(f2);

    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u64, 32), f.size);
    try std.testing.expectEqual(@as(u32, 2), f.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    f.mu.unlock(std.testing.io);

    // Open `cache_fd` was truncated down with the entry.
    var post: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &post));
    try std.testing.expectEqual(@as(u64, 32), @as(u64, @intCast(post.st_size)));
    st.releaseFile(f);
}

test "size reconciliation persists the wipe so a restart cannot reload stale marks" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rcpersist");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rcpersist");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Warm 64-byte entry with pieces 0 and 3 marked and persisted.
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "rc.bin");
    {
        const f = try st.get("rc.bin", 64, sys.monoSec(std.testing.io));
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        f.bits.set(0);
        f.bits.set(3);
        f.mu.unlock(std.testing.io);
        _ = st.saveBits(f, false);
        const blob = try sys.readFileAlloc(gpa, mp, 4096);
        defer gpa.free(blob);
        var side = try piece.Bitfield.decode(gpa, blob, st.piece_size, 64);
        defer side.deinit(gpa);
        try std.testing.expectEqual(@as(u32, 2), side.filled());
    }

    // Create-truncate (`get` at size 0): `reconcile` must persist the wipe to the sidecar
    // so a crash + regrow to 64 cannot reload pre-truncate marks.
    {
        const g = try st.get("rc.bin", 0, sys.monoSec(std.testing.io));
        defer st.releaseFile(g);
        try std.testing.expectEqual(@as(u64, 0), g.size);
    }
    {
        const blob = try sys.readFileAlloc(gpa, mp, 4096);
        defer gpa.free(blob);
        // Restart against a regrown 64-byte file must decode empty, not the old 2 marks.
        var side = try piece.Bitfield.decode(gpa, blob, st.piece_size, 64);
        defer side.deinit(gpa);
        try std.testing.expectEqual(@as(u32, 0), side.filled());
    }

    // `cacheFillIdentified` external-shrink branch must persist its wipe too.
    {
        var zb: [160]u8 = undefined;
        var zz: [160]u8 = undefined;
        const fp = try std.mem.print(&zb, "{s}/rc.bin", .{origin_d});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zz, fp), ""));
        const f = try st.get("rc.bin", 64, sys.monoSec(std.testing.io));
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        f.bits.set(0);
        f.bits.set(3);
        f.mu.unlock(std.testing.io);
        _ = st.saveBits(f, false);

        var chunk: [32]u8 = undefined;
        @memset(&chunk, 0x5A);
        st.cacheFillIdentified("rc.bin", 32, 0, &chunk, OriginId{}, sys.monoSec(std.testing.io));

        const blob = try sys.readFileAlloc(gpa, mp, 4096);
        defer gpa.free(blob);
        var side = try piece.Bitfield.decode(gpa, blob, st.piece_size, 64);
        defer side.deinit(gpa);
        try std.testing.expectEqual(@as(u32, 0), side.filled());
    }
}

test "cacheFillIdentified invalidates stale content when shrink allocation fails" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-shrink-oom");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-shrink-oom");
    defer sys.deleteTree(std.testing.io, cache_d);

    var failing = std.testing.FailingAllocator.init(gpa, .{});
    var st = Store.init(failing.allocator(), std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    const f = try st.get("shrink.bin", 64, 0);
    defer st.releaseFile(f);
    try std.testing.expect(st.copyIntoCache(f, 0, "0123456789abcdef"));
    try std.testing.expect(st.hasPiece(f, 0, 0));
    try std.testing.expect(f.hashes.contains(0));
    const generation = f.writes;

    failing.fail_index = failing.alloc_index;
    st.cacheFillIdentified("shrink.bin", 32, 16, "fedcba9876543210", .{}, 0);
    failing.fail_index = std.math.maxInt(usize);

    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    try std.testing.expectEqual(@as(u32, 0), f.hashes.count());
    try std.testing.expect(f.writes > generation);
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "shrink.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var side = try piece.Bitfield.decode(gpa, blob, 16, 64);
    defer side.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), side.filled());
}

test "cold get persists a stale-sidecar wipe so a restart cannot reload stale marks" {
    // Cold-start miss path (`loadBits` geometry mismatch) must persist the empty sidecar
    // like `reconcile` so a crash + regrow cannot resurrect pre-wipe marks.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-coldwipe");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-coldwipe");
    defer sys.deleteTree(std.testing.io, cache_d);

    var mb: [c.PATH_MAX]u8 = undefined;
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        const f = try st.get("cold.bin", 64, sys.monoSec(std.testing.io));
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        f.bits.set(0);
        f.bits.set(3);
        f.mu.unlock(std.testing.io);
        _ = st.saveBits(f, false);
        const mp = try st.cacheMetaPath(&mb, "cold.bin");
        const blob = try sys.readFileAlloc(gpa, mp, 4096);
        defer gpa.free(blob);
        var side = try piece.Bitfield.decode(gpa, blob, st.piece_size, 64);
        defer side.deinit(gpa);
        try std.testing.expectEqual(@as(u32, 2), side.filled());
    }

    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        // Restart (miss path): create-truncate stats size 0 through `get`.
        const g = try st.get("cold.bin", 0, sys.monoSec(std.testing.io));
        defer st.releaseFile(g);
        try std.testing.expectEqual(@as(u64, 0), g.size);
        const mp = try st.cacheMetaPath(&mb, "cold.bin");
        const blob = try sys.readFileAlloc(gpa, mp, 4096);
        defer gpa.free(blob);
        var side = try piece.Bitfield.decode(gpa, blob, st.piece_size, 64);
        defer side.deinit(gpa);
        try std.testing.expectEqual(@as(u32, 0), side.filled());
    }

    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        // File back at 64 bytes: persisted wipe must still decode empty.
        const h = try st.get("cold.bin", 64, sys.monoSec(std.testing.io));
        defer st.releaseFile(h);
        h.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u32, 0), h.bits.filled());
        h.mu.unlock(std.testing.io);
    }
}

test "copyIntoCache never shrinks bytes a concurrent fill already landed" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-nocut");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-nocut");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Concurrent appends: writer 1 grows to 16, writer 2 appends to 40 and copies,
    // then writer 1 copies. `copyIntoCache` must never `ftruncate` `cache_fd` (pwrite
    // extends on its own; an unlocked `ftruncate(16)` would hole writer 2's marked piece 1).
    var w1: [16]u8 = undefined;
    @memset(&w1, 0xAA);
    var w2: [24]u8 = undefined;
    @memset(&w2, 0xBB);

    st.cacheFillIdentified("app.bin", 16, 0, &w1, OriginId{}, sys.monoSec(std.testing.io));
    st.cacheFillIdentified("app.bin", 40, 16, &w2, OriginId{}, sys.monoSec(std.testing.io));
    {
        const f = st.lookupRef("app.bin").?;
        defer st.releaseFile(f);
        try std.testing.expect(st.copyIntoCache(f, 0, &w1));

        var stbuf: c.struct_stat = undefined;
        try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &stbuf));
        try std.testing.expect(@as(u64, @intCast(stbuf.st_size)) >= 40);

        f.mu.lockUncancelable(std.testing.io);
        const bit1 = f.bits.get(1);
        f.mu.unlock(std.testing.io);
        try std.testing.expect(bit1);

        var rd: [40]u8 = undefined;
        try std.testing.expectEqual(@as(isize, 40), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
        try std.testing.expectEqualSlices(u8, &w1, rd[0..16]);
        try std.testing.expectEqualSlices(u8, &w2, rd[16..40]);
    }
}

test "finishPiece does not mark a fill whose write generation raced" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-fingen");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-fingen");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("gen.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);

    // A truncate/distrust bumping `writes` between `completeFill`'s check and
    // `finishPiece` must drop the fill instead of publishing pre-mutation bytes.
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    f.mu.lockUncancelable(std.testing.io);
    f.writes += 1;
    f.mu.unlock(std.testing.io);
    _ = st.finishPiece(f, 0, true, piece.len(f.size, 0, st.piece_size), null, sys.monoSec(std.testing.io));
    try std.testing.expect(!st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
}

test "size reconciliation does not wipe marks already matching the observed size" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-recon");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-recon");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Grow 16 -> 32 wipes; a fill at 32 must survive a second `get(32)`
    // (locked re-check prevents two racing getters from wiping a fill between them).
    {
        const cold = try st.get("rc2.bin", 16, sys.monoSec(std.testing.io));
        st.releaseFile(cold);
    }
    const f = try st.get("rc2.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, sys.monoSec(std.testing.io)));
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));

    const f2 = try st.get("rc2.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    try std.testing.expectEqual(f, f2);
    try std.testing.expect(st.hasPiece(f2, 0, sys.monoSec(std.testing.io)));
}

test "size reconciliation does not cut a cache fd under an in-flight peer send" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-xferfd");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-xferfd");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("xferfd.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) >= 0);
    var pre: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &pre));
    try std.testing.expectEqual(@as(u64, 64), @as(u64, @intCast(pre.st_size)));

    // Under `xfer` (`serveData`), a shrink `get()` wipes marks but must not `ftruncate`
    // the fd mid-sendfile (would ship hole zeros).
    _ = f.xfer.fetchAdd(1, .monotonic);
    const f2 = try st.get("xferfd.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u64, 32), f.size);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    f.mu.unlock(std.testing.io);
    var post: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &post));
    try std.testing.expectEqual(@as(u64, 64), @as(u64, @intCast(post.st_size)));
    _ = f.xfer.fetchSub(1, .monotonic);
}

test "cacheFillIdentified shrink drops an in-flight fill of a surviving piece" {
    // External shrink must bump `writes` so an in-flight `beginFill` claim cannot
    // mark pre-shrink bytes on the new empty bitfield.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-cfshrink-race");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-cfshrink-race");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("race.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) >= 0);

    var stale: [16]u8 = undefined;
    @memset(&stale, 0xBB);
    var fresh: [16]u8 = undefined;
    @memset(&fresh, 0xAA);

    var round: usize = 0;
    while (round < 50) : (round += 1) {
        {
            f.content_mu.lockUncancelable(std.testing.io);
            defer f.content_mu.unlock(std.testing.io);
            f.mu.lockUncancelable(std.testing.io);
            defer f.mu.unlock(std.testing.io);
            if (f.size != 64) {
                try f.bits.resize(gpa, piece.count(64, st.piece_size));
                f.size = 64;
            }
            @memset(f.bits.bytes, 0);
            f.filling.clearRetainingCapacity();
        }

        var claimed = std.atomic.Value(bool).init(false);
        const filler = try std.Thread.spawn(.{}, struct {
            fn run(s: *Store, file: *Store.Cached, buf: []const u8, ready: *std.atomic.Value(bool)) void {
                const cl = s.beginFill(file, 0, sys.monoSec(std.testing.io)) catch {
                    ready.store(true, .release);
                    return;
                };
                if (cl != .len) {
                    ready.store(true, .release);
                    return;
                }
                ready.store(true, .release);
                _ = s.completeFill(file, 0, buf, null, sys.monoSec(std.testing.io));
            }
        }.run, .{ &st, f, stale[0..], &claimed });

        // Bounded spin until filler sets `claimed`: a filler that fails to
        // run must fail this test, not hang the suite ("always terminates"
        // held only while beginFill kept its side of the bargain).
        {
            const deadline = sys.monoMs(std.testing.io) +| 5_000;
            while (!claimed.load(.acquire) and sys.monoMs(std.testing.io) < deadline)
                std.Thread.yield() catch {};
            try std.testing.expect(claimed.load(.acquire));
        }
        st.cacheFillIdentified("race.bin", 32, 16, &fresh, OriginId{}, sys.monoSec(std.testing.io));
        filler.join();

        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 32), f.size);
        try std.testing.expect(!f.bits.get(0));
        try std.testing.expect(f.bits.get(1));
        f.mu.unlock(std.testing.io);
    }
}

test "completeFill does not overwrite a racing write-through" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wt-race");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wt-race");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("race.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);

    var fresh: [16]u8 = undefined;
    @memset(&fresh, 0xAA);
    var stale: [16]u8 = undefined;
    @memset(&stale, 0xBB);

    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expect(st.copyIntoCache(f, 0, &fresh));
    try std.testing.expect(st.wroteLocally(f));
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &stale, null, sys.monoSec(std.testing.io)));
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));

    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &fresh, &rd);
}

test "an in-flight read pins the bitfield buffer through every size change" {
    // While a reader holds `xfer`, size/identity changes (`reconcile`, `cacheFillIdentified`)
    // must wipe `bits` in place instead of swapping/freeing `bits.bytes`; resize once idle.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-xfer-bits");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-xfer-bits");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("xfer.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    var data: [16]u8 = undefined;
    @memset(&data, 0x5A);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &data, null, sys.monoSec(std.testing.io)));

    // Grow while claimed: the recorded size moves, the buffer does not.
    st.beginXfer(f);
    var grown: [64]u8 = undefined;
    @memset(&grown, 0x11);
    const ptr = f.bits.bytes.ptr;
    st.cacheFillIdentified("xfer.bin", 1024, 64, &grown, OriginId{}, sys.monoSec(std.testing.io));
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u64, 1024), f.size);
    // Undersized on purpose: an appended index reads as uncached and refills.
    try std.testing.expect(!f.bits.get(63));
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as([*]u8, ptr), f.bits.bytes.ptr);
    try std.testing.expectEqual(piece.count(64, st.piece_size), f.bits.nbits);

    // Shrink under `xfer`: clear `bits` in place instead of swapping.
    st.cacheFillIdentified("xfer.bin", 32, 0, &data, OriginId{}, sys.monoSec(std.testing.io));
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u64, 32), f.size);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as([*]u8, ptr), f.bits.bytes.ptr);
    try std.testing.expectEqual(piece.count(64, st.piece_size), f.bits.nbits);

    // Same in-place rule for `reconcile` size/identity changes under `xfer`.
    const f2 = st.getIdentified("xfer.bin", 4096, OriginId{ .ino = 7, .mtime_sec = 1, .known = true }, sys.monoSec(std.testing.io)) catch |err| return err;
    defer st.releaseFile(f2);
    try std.testing.expectEqual(@as([*]u8, ptr), f.bits.bytes.ptr);
    try std.testing.expectEqual(piece.count(64, st.piece_size), f.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    st.endXfer(f);

    // Once idle, the next `reconcile` swaps in a correctly sized bitfield.
    const f3 = st.getIdentified("xfer.bin", 8192, OriginId{ .ino = 7, .mtime_sec = 1, .known = true }, sys.monoSec(std.testing.io)) catch |err| return err;
    defer st.releaseFile(f3);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(piece.count(8192, st.piece_size), f.bits.nbits);
    try std.testing.expectEqual(@as(u64, 8192), f.size);
    f.mu.unlock(std.testing.io);
}

test "a retried fill leaves bits, bytes, and sidecar identical to one run" {
    // Pin fill idempotency under retries (`fetchFromCands` / crash before sidecar save):
    // repeating a fill must leave cache state identical to one run.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dupfill");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-dupfill");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("dupfill.bin", 16, sys.monoSec(std.testing.io));
    var data: [16]u8 = undefined;
    for (0..data.len) |i| data[i] = @intCast(i);
    var hash: [piece.digest_len]u8 = undefined;
    piece.digest(&data, &hash);

    // Run 1: hydrate the piece like a peer or origin fetch would.
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &data, hash, sys.monoSec(std.testing.io)));
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));

    // Run 2 (redelivered fetch): `beginFill` returns `.filled` and blind `completeFill` is a no-op.
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .filled);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &data, hash, sys.monoSec(std.testing.io)));

    // State unchanged: bit, cached bytes, and trusted hash still match.
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &data, &rd);
    const rec = st.expectedHash(f, 0, 0);
    try std.testing.expect(rec != null);
    if (rec) |h| try std.testing.expectEqualSlices(u8, &hash, &h);

    // Persisted sidecar unaffected: fresh reload keeps same marks and bytes.
    st.releaseFile(f);
    const f2 = try st.get("dupfill.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    try std.testing.expect(st.hasPiece(f2, 0, sys.monoSec(std.testing.io)));
    var rd2: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f2, &rd2, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &data, &rd2);
}

test "completeFill drops a stale peer buffer after a partial write-through" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wt-part");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wt-part");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("part.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);

    const patch = [_]u8{ 0xAA, 0xAA, 0xAA, 0xAA };
    var stale: [16]u8 = undefined;
    @memset(&stale, 0xBB);

    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expect(st.copyIntoCache(f, 0, &patch));
    try std.testing.expect(st.wroteLocally(f));
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &stale, null, sys.monoSec(std.testing.io)));
    try std.testing.expect(!st.hasPiece(f, 0, sys.monoSec(std.testing.io)));

    // Neither the unmarked sub-piece write nor the dropped stale peer fill
    // (`0xBB`) touches `cache_fd`: piece 0 stays unmarked and zero-filled.
    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &rd);
}

test "copyIntoCache unmarks overlapping pieces when the cache write fails" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wt-fail");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wt-fail");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Expected-path warning from the refused pwrite; keep it off stderr.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var old: [32]u8 = undefined;
    @memset(&old, 0xAA);
    var patch: [8]u8 = undefined;
    @memset(&patch, 0xBB);

    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

        const f = try st.get("fail.bin", 32, sys.monoSec(std.testing.io));
        defer st.releaseFile(f);
        try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, old[0..16], null, sys.monoSec(std.testing.io)));
        try std.testing.expect((try st.beginFill(f, 1, sys.monoSec(std.testing.io))) == .len);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 1, old[16..32], null, sys.monoSec(std.testing.io)));
        try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
        try std.testing.expect(st.hasPiece(f, 1, sys.monoSec(std.testing.io)));

        // Read-only `cache_fd` forces write-through pwrite failure across both marked
        // pieces (8 bytes at off 12); both marks must clear so stale 0xAA is not served or advertised.
        try std.testing.expect(st.openCache(f) >= 0);
        var dbuf: [c.PATH_MAX]u8 = undefined;
        const dp = try st.cacheDataPath(&dbuf, "fail.bin");
        f.mu.lockUncancelable(std.testing.io);
        sys.close(f.cache_fd);
        const ro = sys.open(dp, c.O_RDONLY | c.O_NOFOLLOW, 0);
        f.cache_fd = ro;
        f.mu.unlock(std.testing.io);
        try std.testing.expect(ro >= 0);

        try std.testing.expect(!st.copyIntoCache(f, 12, &patch));
        try std.testing.expect(st.wroteLocally(f));
        try std.testing.expect(!st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
        try std.testing.expect(!st.hasPiece(f, 1, sys.monoSec(std.testing.io)));
    }

    // Wipe persisted to sidecar so restart cannot reload stale marks.
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        const f = try st.get("fail.bin", 32, sys.monoSec(std.testing.io));
        defer st.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
        f.mu.unlock(std.testing.io);
    }
}

test "originPath and cacheDataPath refuse a rel that fails relOk" {
    const gpa = std.testing.allocator;
    var st = Store.init(gpa, std.testing.io, "/o", "/c", 16);
    defer st.deinit();
    var buf: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectError(error.NameTooLong, st.originPath(&buf, "../etc/passwd"));
    try std.testing.expectError(error.NameTooLong, st.originPath(&buf, "/etc/passwd"));
    try std.testing.expectError(error.NameTooLong, st.originPath(&buf, "a/../b"));
    try std.testing.expectError(error.NameTooLong, st.cacheDataPath(&buf, "../x"));
    const ok = try st.originPath(&buf, "a.bin");
    try std.testing.expect(std.mem.endsWith(u8, std.mem.span(ok), "/o/a.bin"));
    const root = try st.originPath(&buf, "");
    try std.testing.expectEqualStrings("/o", std.mem.span(root));
}

test "manifestsDirPath and manifestPath join under origin/.cluster/manifests" {
    const gpa = std.testing.allocator;
    var st = Store.init(gpa, std.testing.io, "/o", "/c", 16);
    defer st.deinit();
    var buf: [c.PATH_MAX]u8 = undefined;
    const d = try st.manifestsDirPath(&buf);
    try std.testing.expectEqualStrings("/o/.cluster/manifests", std.mem.span(d));
    const p = try st.manifestPath(&buf, "a.bin");
    const span = std.mem.span(p);
    try std.testing.expect(std.mem.startsWith(u8, span, "/o/.cluster/manifests/"));
    try std.testing.expect(std.mem.find(u8, span, "a.bin") == null);
}

test "sidecarPieceSize reads the cache meta header and ignores a missing sidecar" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-sps");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-sps");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    try std.testing.expect(st.sidecarPieceSize("a.bin") == null);
    try writeFilledSidecar(&st, "a.bin", 64, &.{0});
    try std.testing.expectEqual(@as(?u32, 16), st.sidecarPieceSize("a.bin"));
    try std.testing.expect(st.sidecarPieceSize("../x") == null);
}

/// Builds a trailer seed from raw numeric fields (`known` is reader-side).
fn oidSeed(sec: i64, nsec: i64, ino: u64) [OriginId.encoded_len]u8 {
    var b: [OriginId.encoded_len]u8 = @splat(0);
    const id: OriginId = .{ .mtime_sec = sec, .mtime_nsec = nsec, .ino = ino, .known = true };
    id.write(&b);
    return b;
}

const seed_oid_zero = fuzzcorpus.entry(&oidSeed(0, 0, 0));
const seed_oid_known = fuzzcorpus.entry(&oidSeed(1, 2, 3));
// Non-kernel stamps: far-future and pre-epoch negative seconds.
const seed_oid_future = fuzzcorpus.entry(&oidSeed(std.math.maxInt(i64), 0, 1));
const seed_oid_past = fuzzcorpus.entry(&oidSeed(std.math.minInt(i64), std.math.minInt(i64), 1));
// Negative nsec with positive sec: larger sec must win.
const seed_oid_neg_nsec = fuzzcorpus.entry(&oidSeed(100, -1, 1));
// Overflowing nsec must carry into sec rather than alias lower seconds.
const seed_oid_over_nsec = fuzzcorpus.entry(&oidSeed(100, 2_000_000_005, 1));
const seed_oid_nsec_only = fuzzcorpus.entry(&oidSeed(100, 999_999_999, 1));
const seed_oid_ino_only = fuzzcorpus.entry(&oidSeed(100, 1, 7));
const seed_oid_ff = fuzzcorpus.entry(&@as([OriginId.encoded_len]u8, @splat(0xff)));
const seed_oid_80 = fuzzcorpus.entry(&@as([OriginId.encoded_len]u8, @splat(0x80)));
const seed_oid_max_ino = fuzzcorpus.entry(&oidSeed(0, 0, std.math.maxInt(u64)));
const seed_oid_past_one = fuzzcorpus.entry(&oidSeed(-1, 0, 0));

const fuzz_oid_corpus = [_][]const u8{
    &seed_oid_zero,
    &seed_oid_known,
    &seed_oid_future,
    &seed_oid_past,
    &seed_oid_neg_nsec,
    &seed_oid_over_nsec,
    &seed_oid_nsec_only,
    &seed_oid_ino_only,
    &seed_oid_ff,
    &seed_oid_80,
    &seed_oid_max_ino,
    &seed_oid_past_one,
};

/// Independent `std.math.order` restatement of `OriginId.contentChanged`.
fn refContentChanged(recorded: OriginId, observed: OriginId) bool {
    if (!recorded.known or !observed.known) return false;
    if (recorded.ino != observed.ino) return true;
    if (recorded.ctime_known == observed.ctime_known and refCtimeLess(recorded, observed))
        return true;
    return refMtimeLess(recorded, observed);
}

fn refEql(a: OriginId, b: OriginId) bool {
    if (!a.known or !b.known) return false;
    if (a.ino != b.ino) return false;
    if (std.math.order(a.mtime_sec, b.mtime_sec) != .eq) return false;
    if (a.mtime_nsec != b.mtime_nsec) return false;
    if (a.ctime_known == b.ctime_known)
        return a.ctime_sec == b.ctime_sec and a.ctime_nsec == b.ctime_nsec;
    return true;
}

fn refNormalizeStamp(sec: i64, nsec: i64) struct { sec: i64, nsec: i64 } {
    const carry = @divFloor(nsec, 1_000_000_000);
    const rem = nsec -| carry *| 1_000_000_000;
    const shifted = std.math.add(i64, sec, carry) catch {
        if (carry > 0) return .{ .sec = std.math.maxInt(i64), .nsec = 999_999_999 };
        return .{ .sec = std.math.minInt(i64), .nsec = 0 };
    };
    return .{ .sec = shifted, .nsec = rem };
}

/// Independent restatement of the ctime-pair normalization in `read`.
fn refNormalizedCtimeSec(raw: *const [OriginId.encoded_len]u8) i64 {
    const sec = std.mem.readInt(i64, raw[24..32], .little);
    const nsec = std.mem.readInt(i64, raw[32..40], .little);
    return refNormalizeStamp(sec, nsec).sec;
}

fn refNormalizedCtimeNsec(raw: *const [OriginId.encoded_len]u8) i64 {
    const nsec = std.mem.readInt(i64, raw[32..40], .little);
    const sec = std.mem.readInt(i64, raw[24..32], .little);
    return refNormalizeStamp(sec, nsec).nsec;
}

/// Lexicographic `(mtime_sec, mtime_nsec)` `<` check.
fn refMtimeLess(a: OriginId, b: OriginId) bool {
    return switch (std.math.order(a.mtime_sec, b.mtime_sec)) {
        .lt => true,
        .gt => false,
        .eq => a.mtime_nsec < b.mtime_nsec,
    };
}

fn refCtimeLess(a: OriginId, b: OriginId) bool {
    return switch (std.math.order(a.ctime_sec, b.ctime_sec)) {
        .lt => true,
        .gt => false,
        .eq => a.ctime_nsec < b.ctime_nsec,
    };
}

/// Independent restatement of `OriginId.read`'s floor-carry normalization.
fn refNormalizedSec(raw: *const [OriginId.encoded_len]u8, off: usize) i64 {
    const sec = std.mem.readInt(i64, raw[off..][0..8], .little);
    const nsec = std.mem.readInt(i64, raw[off + 8 ..][0..8], .little);
    return refNormalizeStamp(sec, nsec).sec;
}

fn refNormalizedNsec(raw: *const [OriginId.encoded_len]u8, off: usize) i64 {
    const sec = std.mem.readInt(i64, raw[off..][0..8], .little);
    const nsec = std.mem.readInt(i64, raw[off + 8 ..][0..8], .little);
    return refNormalizeStamp(sec, nsec).nsec;
}

/// Lexicographic `(mtime_sec, mtime_nsec)` `>` check (inverse of `refMtimeLess`).
fn refStampNewer(a: OriginId, b: OriginId) bool {
    return refMtimeLess(b, a) or refCtimeLess(b, a);
}

/// Fuzzes 40-byte `OriginId` trailer decoding (`read`/`write` round-trip, floor-carry
/// normalization, and `eql`/`contentChanged`/`newerThanMtime` invariants against an
/// independent scalar oracle) so hostile shared-storage stamps cannot wedge retries
/// or accept stale manifests.
fn fuzzOriginIdOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [2 * OriginId.encoded_len]u8 = undefined;
    const bytes = buf[0..smith.slice(&buf)];
    // Short slices zero-pad so all-zero and truncated-blob shapes are reachable.
    var raws: [2][OriginId.encoded_len]u8 = @splat(@splat(0));
    for (raws[0..2], 0..) |*raw, i| {
        const off = @min(i * OriginId.encoded_len, bytes.len);
        const take = @min(bytes.len - off, OriginId.encoded_len);
        @memcpy(raw[0..take], bytes[off..][0..take]);
    }

    const a = OriginId.read(&raws[0]);
    const b = OriginId.read(&raws[1]);

    // `read` always marks `known = true` so downstream predicates run on hostile stamps.
    for ([_]OriginId{ a, b }) |id| {
        try std.testing.expect(id.known);
        // `write`/`read` round-trips normalized raw bytes verbatim.
        var out: [OriginId.encoded_len]u8 = undefined;
        id.write(&out);
        try std.testing.expect(OriginId.eql(id, OriginId.read(&out)));
    }
    // `read` floor-carries out-of-range `nsec` into `sec` (saturating at `i64` bounds);
    // kernel stamps pass through unchanged.
    try std.testing.expectEqual(
        refNormalizedSec(&raws[0], 0),
        a.mtime_sec,
    );
    try std.testing.expectEqual(
        refNormalizedNsec(&raws[0], 0),
        a.mtime_nsec,
    );
    try std.testing.expectEqual(
        refNormalizedSec(&raws[0], 24),
        a.ctime_sec,
    );
    try std.testing.expectEqual(
        refNormalizedNsec(&raws[0], 24),
        a.ctime_nsec,
    );
    try std.testing.expectEqual(
        std.mem.readInt(u64, raws[0][16..24], .little),
        a.ino,
    );
    try std.testing.expectEqual(refNormalizedCtimeSec(&raws[0]), a.ctime_sec);
    try std.testing.expectEqual(refNormalizedCtimeNsec(&raws[0]), a.ctime_nsec);
    try std.testing.expect(a.ctime_known);

    for ([_][2]OriginId{ .{ a, b }, .{ b, a } }) |pair| {
        const recorded = pair[0];
        const observed = pair[1];
        try std.testing.expectEqual(
            refContentChanged(recorded, observed),
            OriginId.contentChanged(recorded, observed),
        );
        try std.testing.expectEqual(
            refEql(recorded, observed),
            OriginId.eql(recorded, observed),
        );
    }

    // An identity is never newer than its own mtime/ctime (else self-published manifests reject).
    var st_a: c.struct_stat = std.mem.zeroes(c.struct_stat);
    st_a.st_mtim.tv_sec = a.mtime_sec;
    st_a.st_mtim.tv_nsec = a.mtime_nsec;
    st_a.st_ctim.tv_sec = a.ctime_sec;
    st_a.st_ctim.tv_nsec = a.ctime_nsec;
    st_a.st_ino = @intCast(a.ino);
    try std.testing.expect(!a.newerThanMtime(st_a));

    // Distinct `(sec, nsec)` stamps are totally ordered so two records cannot both look newer.
    const st_b: c.struct_stat = blk: {
        var s: c.struct_stat = std.mem.zeroes(c.struct_stat);
        s.st_mtim.tv_sec = b.mtime_sec;
        s.st_mtim.tv_nsec = b.mtime_nsec;
        s.st_ctim.tv_sec = b.ctime_sec;
        s.st_ctim.tv_nsec = b.ctime_nsec;
        s.st_ino = @intCast(b.ino);
        break :blk s;
    };
    const a_newer_b = a.newerThanMtime(st_b);
    const b_newer_a = b.newerThanMtime(st_a);
    try std.testing.expectEqual(refStampNewer(a, b), a_newer_b);
    try std.testing.expectEqual(refStampNewer(b, a), b_newer_a);
    if (!OriginId.eql(a, b)) {
        // `newerThanMtime` is a partial order over `(mtime, ctime)` (pinned-mtime rewrites
        // can advance only ctime); pin the no-change direction when neither stamp is newer.
        if (!refStampNewer(a, b)) try std.testing.expect(!a_newer_b);
        if (!refStampNewer(b, a)) try std.testing.expect(!b_newer_a);
    }

    // `eql` implies neither changed nor strictly newer in either direction.
    if (OriginId.eql(a, b)) {
        try std.testing.expect(!a_newer_b);
        try std.testing.expect(!b_newer_a);
        try std.testing.expect(!OriginId.contentChanged(a, b));
        try std.testing.expect(!OriginId.contentChanged(b, a));
    }

    // Unknown identity opts out of all checks (legacy trailer-less sidecars still load).
    const unknown = OriginId{};
    try std.testing.expect(!OriginId.eql(unknown, a));
    try std.testing.expect(!OriginId.eql(a, unknown));
    try std.testing.expect(!OriginId.contentChanged(unknown, a));
    try std.testing.expect(!OriginId.contentChanged(a, unknown));
    try std.testing.expect(!unknown.newerThanMtime(st_a));
}

test "fuzz origin identity trailer decodes, round-trips, and orders the way the loaders assume" {
    try std.testing.fuzz({}, fuzzOriginIdOne, .{ .corpus = &fuzz_oid_corpus });
}

test "OriginId read normalizes an out-of-range nanosecond field from shared storage" {
    // Planted out-of-range `nsec` (e.g. `(100, 2_000_000_005)`) would alias below kernel
    // stamp `(101, 0)` under lexicographic `(sec, nsec)` order; floor-carry on decode
    // normalizes it to `(102, 5)` while kernel stamps pass through unchanged.
    var raw: [OriginId.encoded_len]u8 = undefined;
    const planted: OriginId = .{ .mtime_sec = 100, .mtime_nsec = 2_000_000_005, .ino = 7, .known = true };
    planted.write(&raw);
    const carried = OriginId.read(&raw);
    try std.testing.expectEqual(@as(i64, 102), carried.mtime_sec);
    try std.testing.expectEqual(@as(i64, 5), carried.mtime_nsec);
    const kernel: OriginId = .{ .mtime_sec = 102, .mtime_nsec = 5, .ino = 7, .known = true };
    try std.testing.expect(OriginId.eql(carried, kernel));
    try std.testing.expect(!OriginId.contentChanged(kernel, carried));
    try std.testing.expect(!OriginId.contentChanged(carried, kernel));

    // Negative overflow borrows a second, never leaves a negative remainder.
    const planted_neg: OriginId = .{ .mtime_sec = 100, .mtime_nsec = -1, .ino = 7, .known = true };
    planted_neg.write(&raw);
    const floored = OriginId.read(&raw);
    try std.testing.expectEqual(@as(i64, 99), floored.mtime_sec);
    try std.testing.expectEqual(@as(i64, 999_999_999), floored.mtime_nsec);
    const kernel_neg: OriginId = .{ .mtime_sec = 99, .mtime_nsec = 999_999_999, .ino = 7, .known = true };
    try std.testing.expect(OriginId.eql(floored, kernel_neg));

    // Carry past `i64` max pins to `(max, 999_999_999)`, not `(max, 0)`: the
    // latter aliases the exact bound stamp, so a planted 2 s overflow read as
    // unchanged content. `(max, 1s)` stays distinct from `(max, 0)` and from
    // `(max, 5)` (which normalizes in-range, no overflow).
    const planted_max: OriginId = .{ .mtime_sec = std.math.maxInt(i64), .mtime_nsec = 2_000_000_000, .ino = 7, .known = true };
    planted_max.write(&raw);
    const capped = OriginId.read(&raw);
    try std.testing.expectEqual(std.math.maxInt(i64), capped.mtime_sec);
    try std.testing.expectEqual(@as(i64, 999_999_999), capped.mtime_nsec);
    const at_max: OriginId = .{ .mtime_sec = std.math.maxInt(i64), .mtime_nsec = 0, .ino = 7, .known = true };
    try std.testing.expect(OriginId.contentChanged(at_max, capped));
    try std.testing.expect(!OriginId.contentChanged(capped, at_max));
    const planted_max1: OriginId = .{ .mtime_sec = std.math.maxInt(i64), .mtime_nsec = 1_000_000_000, .ino = 7, .known = true };
    planted_max1.write(&raw);
    const capped1 = OriginId.read(&raw);
    try std.testing.expectEqual(capped.mtime_sec, capped1.mtime_sec);
    try std.testing.expectEqual(capped.mtime_nsec, capped1.mtime_nsec);
    // Mirror at `i64` min: borrow past the bound pins to `(min, 0)`.
    const planted_min: OriginId = .{ .mtime_sec = std.math.minInt(i64), .mtime_nsec = -1, .ino = 7, .known = true };
    planted_min.write(&raw);
    const floored_min = OriginId.read(&raw);
    try std.testing.expectEqual(std.math.minInt(i64), floored_min.mtime_sec);
    try std.testing.expectEqual(@as(i64, 0), floored_min.mtime_nsec);
    const at_min: OriginId = .{ .mtime_sec = std.math.minInt(i64), .mtime_nsec = 999_999_999, .ino = 7, .known = true };
    try std.testing.expect(OriginId.contentChanged(floored_min, at_min));
    try std.testing.expect(!OriginId.contentChanged(at_min, floored_min));
}

test "store get file size update and pin" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pin");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pin");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f1 = try st.get("bar.bin", 32, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(@as(u64, 32), f1.size);
    try std.testing.expectEqual(@as(u32, 2), f1.bits.nbits);

    const f2 = try st.get("bar.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(f1, f2);
    try std.testing.expectEqual(@as(u64, 64), f2.size);
    try std.testing.expectEqual(@as(u32, 4), f2.bits.nbits);

    try std.testing.expectEqual(@as(i32, 0), st.setPin("bar.bin", true));
    try std.testing.expect(st.pinExists("bar.bin"));
    try std.testing.expectEqual(@as(i32, 0), st.setPin("bar.bin", false));
    try std.testing.expect(!st.pinExists("bar.bin"));

    // Dropping both refs frees the entry (testing allocator checks leaks/double-free).
    st.releaseFile(f1);
    st.releaseFile(f2);
}

test "forget drops bits, fd, and disk artifacts for the path" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-forget");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-forget");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f1 = try st.get("gone.bin", 64, sys.monoSec(std.testing.io));
    f1.mu.lockUncancelable(std.testing.io);
    f1.bits.set(0);
    f1.bits.set(3);
    f1.mu.unlock(std.testing.io);
    try std.testing.expect(st.saveBits(f1, false));
    try std.testing.expect(st.openCache(f1) >= 0);

    // No live entry: artifacts from an earlier process must still be purged.
    try writeFilledSidecar(&st, "never-known.bin", 64, &.{ 0, 3 });
    var db: [c.PATH_MAX]u8 = undefined;
    const stale_data = try st.cacheDataPath(&db, "never-known.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(stale_data, "0123456789abcdef" ++ "0123456789abcdef" ++ "0123456789abcdef" ++ "0123456789abcdef"));
    var mb: [c.PATH_MAX]u8 = undefined;
    const stale_meta = try st.cacheMetaPath(&mb, "never-known.bin");
    var pb: [c.PATH_MAX]u8 = undefined;
    const stale_pin = try st.cachePinPath(&pb, "never-known.bin");
    try std.testing.expectEqual(@as(i32, 0), st.setPin("never-known.bin", true));
    var st_buf: c.struct_stat = undefined;
    for ([_][*:0]const u8{ stale_meta, stale_data, stale_pin }) |path| {
        try std.testing.expectEqual(@as(i32, 0), sys.statPath(path, &st_buf));
    }
    st.forget("never-known.bin");
    for ([_][*:0]const u8{ stale_meta, stale_data, stale_pin }) |path| {
        try std.testing.expectEqual(-@as(i32, c.ENOENT), sys.statPath(path, &st_buf));
    }

    st.forget("gone.bin");
    // Evicted from map so `get()` builds fresh; old pointer, cleared bits, and open
    // `cache_fd` stay valid until last `releaseFile` (avoids mid-I/O fd reuse).
    const f2 = try st.get("gone.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expect(f2 != f1);
    f1.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u32, 0), f1.bits.filled());
    try std.testing.expect(f1.cache_fd >= 0);
    f1.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(u32, 0), f2.bits.filled());
    const meta = try st.cacheMetaPath(&mb, "gone.bin");
    try std.testing.expect(sys.statPath(meta, &st_buf) != 0);
    const data = try st.cacheDataPath(&db, "gone.bin");
    try std.testing.expect(sys.statPath(data, &st_buf) != 0);
    st.releaseFile(f1);
    st.releaseFile(f2);
}

test "corrupt sidecar degrades to empty bitfield" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-corrupt");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-corrupt");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Silence expected `loadBits` reset warnings during torn-sidecar checks.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Torn sidecar shorter than header must degrade to empty, not fail reads.
    var mb: [c.PATH_MAX]u8 = undefined;
    const torn = try st.cacheMetaPath(&mb, "torn.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(torn, "MF"));

    const f1 = try st.get("torn.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(@as(u32, 4), f1.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f1.bits.filled());

    // Plausible length but wrong magic must also reset, not fail.
    var bb: [c.PATH_MAX]u8 = undefined;
    const bad = try st.cacheMetaPath(&bb, "bad.bin");
    const bad_data: [32]u8 = @splat('X');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(bad, &bad_data));

    const f2 = try st.get("bad.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(@as(u32, 4), f2.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f2.bits.filled());
    st.releaseFile(f1);
    st.releaseFile(f2);
}

test "unreadable sidecar degrades to empty bitfield with a named warning" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-unreadable");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-unreadable");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Regular file blocking `meta/` subdir triggers deterministic ENOTDIR (even as root);
    // `loadBits` must log the error and build an empty entry rather than resetting silently.
    var zb: [192]u8 = undefined;
    var zz: [192]u8 = undefined;
    const blocker = try std.mem.print(&zb, "{s}/meta/blocker", .{cache_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zz, blocker), "x"));

    // Silence expected warning for fault injection.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const f = try st.get("blocker/x.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u32, 4), f.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
}

test "forget evicts after release and reapIdle frees idle empty entries" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-reap");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-reap");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Virtual monotonic clock drives `reapIdle` without sleeping.
    const t0: i64 = 1_000_000;

    // `forget` evicts immediately; entry and open `cache_fd` survive until last `releaseFile`.
    const f1 = try st.get("cycle.bin", 64, t0);
    try std.testing.expectEqual(@as(usize, 1), st.files.count());
    try std.testing.expect(st.openCache(f1) >= 0);
    st.forget("cycle.bin");
    try std.testing.expectEqual(@as(usize, 0), st.files.count());
    f1.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f1.cache_fd >= 0);
    f1.mu.unlock(std.testing.io);
    st.releaseFile(f1);

    // A filled entry survives the reaper, but its idle fd is closed...
    const f2 = try st.get("kept.bin", 64, t0);
    try std.testing.expect(st.openCache(f2) >= 0);
    f2.mu.lockUncancelable(std.testing.io);
    f2.bits.set(0);
    f2.mu.unlock(std.testing.io);
    st.releaseFile(f2);

    // ...while an empty idle entry is evicted outright.
    const f3 = try st.get("empty.bin", 64, t0);
    st.releaseFile(f3);

    // Pinned idle empty entry must survive `reapIdle`.
    const f4 = try st.get("held.bin", 64, t0);
    try std.testing.expectEqual(@as(i32, 0), st.setPin("held.bin", true));
    st.releaseFile(f4);

    st.reapIdle(t0 + 3600, 60);
    try std.testing.expectEqual(@as(usize, 2), st.files.count());
    const f4b = st.lookupRef("held.bin").?;
    try std.testing.expectEqual(f4, f4b);
    st.releaseFile(f4b);
    try std.testing.expectEqual(@as(i32, 0), st.setPin("held.bin", false));
    const f2b = st.lookupRef("kept.bin").?;
    try std.testing.expectEqual(f2, f2b);
    f2b.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(c_int, -1), f2b.cache_fd);
    try std.testing.expect(f2b.bits.get(0));
    f2b.mu.unlock(std.testing.io);
    st.releaseFile(f2b);
}

test "reapIdle allocation failure leaves the idle set intact" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-reap-oom");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-reap-oom");
    defer sys.deleteTree(std.testing.io, cache_d);

    var failing = std.testing.FailingAllocator.init(gpa, .{});
    var st = Store.init(failing.allocator(), std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const t0: i64 = 1_000_000;
    const a = try st.get("a.bin", 64, t0);
    st.releaseFile(a);
    const b = try st.get("b.bin", 64, t0);
    st.releaseFile(b);
    try std.testing.expectEqual(@as(usize, 2), st.files.count());

    // Fail candidate-list alloc: must abort instead of reaping a hash-order prefix.
    failing.fail_index = failing.alloc_index;
    st.reapIdle(t0 + 3600, 60);
    try std.testing.expectEqual(@as(usize, 2), st.files.count());
    try std.testing.expect(st.files.contains("a.bin"));
    try std.testing.expect(st.files.contains("b.bin"));

    failing.fail_index = std.math.maxInt(usize);
    st.reapIdle(t0 + 3600, 60);
    try std.testing.expectEqual(@as(usize, 0), st.files.count());
}

test "distrust drops sidecar and live marks but keeps data bytes and pins" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-distrust");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-distrust");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Cached piece + pin: `distrust` drops trust state (sidecar + marks) without deleting data or pin.
    const f = try st.get("d.bin", 32, sys.monoSec(std.testing.io));
    try std.testing.expect(st.openCache(f) >= 0);
    try std.testing.expectEqual(@as(isize, 32), sys.pwriteAll(f.cache_fd, "0123456789abcdef0123456789abcdef", 0));
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(1);
    f.mu.unlock(std.testing.io);
    _ = st.saveBits(f, false);
    try std.testing.expectEqual(@as(i32, 0), st.setPin("d.bin", true));
    st.releaseFile(f);

    const e0 = st.purgeEpochLocked("d.bin");
    st.distrust("d.bin");
    try std.testing.expectEqual(e0 + 1, st.purgeEpochLocked("d.bin"));

    var mb: [c.PATH_MAX]u8 = undefined;
    var db: [c.PATH_MAX]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    // Sidecar unlinked so reloads cannot resurrect pre-write bits.
    const mp = try st.cacheMetaPath(&mb, "d.bin");
    try std.testing.expect(sys.statPath(mp, &stbuf) != 0);
    // Data file and pin stay (unmarked pieces refill over intact bytes).
    const dp = try st.cacheDataPath(&db, "d.bin");
    try std.testing.expect(sys.statPath(dp, &stbuf) == 0);
    try std.testing.expect(st.pinExists("d.bin"));

    // The live entry's marks are cleared under the same contract.
    const f2 = st.lookupRef("d.bin").?;
    defer st.releaseFile(f2);
    f2.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u32, 0), f2.bits.filled());
    f2.mu.unlock(std.testing.io);
    try std.testing.expect(st.wroteLocally(f2));

    // A rel with no live entry still loses its persisted sidecar.
    _ = try st.cacheMetaPath(&mb, "ghost.bin");
    var ghost_bits = try piece.Bitfield.init(gpa, 2);
    defer ghost_bits.deinit(gpa);
    var blob_buf: [64]u8 = undefined;
    const blob = try ghost_bits.encodeTo(16, 32, &blob_buf);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(mp, blob));
    st.distrust("ghost.bin");
    try std.testing.expect(sys.statPath(mp, &stbuf) != 0);

    // The next build starts from nothing instead of the dropped bits.
    const f3 = try st.get("ghost.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f3);
    f3.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u32, 0), f3.bits.filled());
    f3.mu.unlock(std.testing.io);
}

test "a finisher racing distrust never republishes the wiped marks" {
    // Regression harness: `distrust` must unlink sidecar and clear live marks atomically
    // under `sidecar_mu -> file.mu` so a racing `finishPiece` cannot write bits 0/1 back to disk.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dt-race");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-dt-race");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("dt.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) >= 0);

    var stop = std.atomic.Value(bool).init(false);
    const filler = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, file: *Store.Cached, halt: *std.atomic.Value(bool)) void {
            while (!halt.load(.acquire)) {
                // Piece 3 is a fresh post-write hydration (re-marking across `distrust` is valid).
                if ((s.beginFill(file, 3, sys.monoSec(std.testing.io)) catch return) == .len)
                    _ = s.finishPiece(file, 3, true, piece.len(file.size, 3, s.piece_size), null, sys.monoSec(std.testing.io));
            }
        }
    }.run, .{ &st, f, &stop });
    defer {
        stop.store(true, .release);
        filler.join();
    }

    var round: usize = 0;
    while (round < 50) : (round += 1) {
        // Seed pre-write marks in memory and on disk.
        f.mu.lockUncancelable(std.testing.io);
        f.bits.set(0);
        f.bits.set(1);
        f.mu.unlock(std.testing.io);
        _ = st.saveBits(f, false);

        st.distrust("dt.bin");

        var mb: [c.PATH_MAX]u8 = undefined;
        const mp = try st.cacheMetaPath(&mb, "dt.bin");
        var blob_buf: [4096]u8 = undefined;
        if (sys.readFileBuf(&blob_buf, mp)) |blob| {
            // Torn/empty snapshots from a racing post-distrust save are expected (`loadBits`
            // treats them as empty); any decodable snapshot must have bits 0 and 1 clear.
            const decoded = piece.Bitfield.decode(gpa, blob, st.piece_size, 64) catch continue;
            defer gpa.free(decoded.bytes);
            try std.testing.expect(!decoded.get(0));
            try std.testing.expect(!decoded.get(1));
        } else |_| {}
    }
}

test "punchPiece refuses while a peer transfer is inflight" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-xfer");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-xfer");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Virtual clock drives the recency race window deterministically without sleeping.
    const t0: i64 = 50_000;

    const f = try st.get("busy.bin", 64, t0);
    defer st.releaseFile(f);
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(0);
    f.mu.unlock(std.testing.io);

    _ = f.xfer.fetchAdd(1, .monotonic);
    try std.testing.expect(!st.punchPiece(f, 0, t0 + 3600));
    // Passive check (avoid `hasPiece`, which refreshes `last_access`).
    f.mu.lockUncancelable(std.testing.io);
    const piece0_cached = f.bits.get(0);
    f.mu.unlock(std.testing.io);
    try std.testing.expect(piece0_cached);

    // Transfer done: the idle cached piece culls normally.
    _ = f.xfer.fetchSub(1, .monotonic);
    try std.testing.expect(st.punchPiece(f, 0, t0 + 3600));
    try std.testing.expect(!st.hasPiece(f, 0, t0 + 3600));
}

test "readCache holds xfer for the read and restores it" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rdxfer");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rdxfer");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const content = "0123456789abcdef";
    const f = try st.get("warm.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, content, null, sys.monoSec(std.testing.io)));

    // Warm read holds `xfer` across `pread` (blocking `punchPiece`) and balances back to 0.
    try std.testing.expectEqual(@as(u32, 0), f.xfer.load(.monotonic));
    var dbuf: [content.len]u8 = undefined;
    try std.testing.expectEqual(@as(isize, content.len), st.readCache(f, &dbuf, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, content, &dbuf);
    try std.testing.expectEqual(@as(u32, 0), f.xfer.load(.monotonic));

    // Once no read is in flight, the idle piece still culls normally.
    const idle = sys.monoSec(std.testing.io) + 3600;
    try std.testing.expect(st.punchPiece(f, 0, idle));
    try std.testing.expect(!st.hasPiece(f, 0, idle));
}

test "copyIntoCache does not pwrite under an in-flight transfer" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wt-xfer");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wt-xfer");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var first: [16]u8 = undefined;
    @memset(&first, 0xAA);
    var next: [16]u8 = undefined;
    @memset(&next, 0xBB);

    const f = try st.get("xferwt.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.copyIntoCache(f, 0, &first));
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));

    // Under `xfer`, a write-through of different bytes must skip pwrite (avoiding mixed
    // 0xAA/0xBB bytes in flight) and clear overlapping marks.
    st.beginXfer(f);
    try std.testing.expect(!st.copyIntoCache(f, 0, &next));
    try std.testing.expect(st.wroteLocally(f));
    try std.testing.expect(!st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &first, &rd);
    st.endXfer(f);

    // Identical-bytes retry under `xfer` stays a no-op (skips pwrite, keeps marks/`writes`).
    const f2 = try st.get("retry.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    try std.testing.expect(st.copyIntoCache(f2, 0, &first));
    f2.mu.lockUncancelable(std.testing.io);
    const w0 = f2.writes;
    f2.mu.unlock(std.testing.io);
    st.beginXfer(f2);
    try std.testing.expect(st.copyIntoCache(f2, 0, &first));
    try std.testing.expect(st.hasPiece(f2, 0, sys.monoSec(std.testing.io)));
    f2.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(w0, f2.writes);
    f2.mu.unlock(std.testing.io);
    st.endXfer(f2);
}

test "fill completion and piece probes refresh the cull recency window" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-recency-fill");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-recency-fill");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Virtual clock: fill starts at `t0` and finishes an hour later (> `recency_secs`).
    const t0: i64 = 100_000;

    const f = try st.get("slow.bin", 64, t0);
    defer st.releaseFile(f);

    // Fill completion must refresh `last_access` so slow fills (> `recency_secs`)
    // cannot be punched before the caller reads them.
    try std.testing.expect((try st.beginFill(f, 0, t0)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0 + 3600));
    try std.testing.expect(!st.punchPiece(f, 0, t0 + 3600));
    try std.testing.expect(st.hasPiece(f, 0, t0 + 3600));

    // `hasPiece` must also stamp `last_access` to guard the warm-read check-to-`readCache` window.
    var probe_time = t0 + 3600;
    for ([_]u32{ 0, 1 }) |idx| {
        probe_time += Store.recency_secs;
        try std.testing.expectEqual(idx == 0, st.hasPiece(f, idx, probe_time));
        try std.testing.expect(!st.punchPiece(f, 0, probe_time));
        try std.testing.expect(!st.punchPiece(f, 0, probe_time + Store.recency_secs - 1));
    }

    // Past `recency_secs`, the piece culls normally.
    const expired = probe_time + Store.recency_secs;
    try std.testing.expect(st.punchPiece(f, 0, expired));
    try std.testing.expect(!st.hasPiece(f, 0, expired));
}

// FUSE write replay: second apply of identical bytes must leave
// generations and marks identical to one apply (cf. truncate/create replay guards).
test "a write applied twice ends in the same state as applied once" {
    const gpa = std.testing.allocator;
    var ob1: [128]u8 = undefined;
    var cb1: [128]u8 = undefined;
    var ob2: [128]u8 = undefined;
    var cb2: [128]u8 = undefined;
    const origin_1 = try sys.scratchDir(&ob1, "modelfs-o-wr-once");
    defer sys.deleteTree(std.testing.io, origin_1);
    const cache_1 = try sys.scratchDir(&cb1, "modelfs-c-wr-once");
    defer sys.deleteTree(std.testing.io, cache_1);
    const origin_2 = try sys.scratchDir(&ob2, "modelfs-o-wr-twice");
    defer sys.deleteTree(std.testing.io, origin_2);
    const cache_2 = try sys.scratchDir(&cb2, "modelfs-c-wr-twice");
    defer sys.deleteTree(std.testing.io, cache_2);
    const payload: [16]u8 = @splat('K');
    const oid = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 700, .known = true };
    var once = Store.init(gpa, std.testing.io, origin_1, cache_1, 16);
    defer once.deinit();
    try std.testing.expectEqual(@as(i32, 0), once.ensureLayout());
    const f1 = try once.getIdentified("wr.bin", 16, oid, 1_000);
    defer once.releaseFile(f1);
    const b1 = once.snapshotWriteBase("wr.bin");
    defer if (b1.file) |bf| once.releaseFile(bf);
    once.applyWriteThrough(b1, "wr.bin", 16, 16, 0, &payload, oid, 1_000);
    var twice = Store.init(gpa, std.testing.io, origin_2, cache_2, 16);
    defer twice.deinit();
    try std.testing.expectEqual(@as(i32, 0), twice.ensureLayout());
    const f2 = try twice.getIdentified("wr.bin", 16, oid, 1_000);
    defer twice.releaseFile(f2);
    inline for (0..2) |_| {
        const b2 = twice.snapshotWriteBase("wr.bin");
        defer if (b2.file) |bf| twice.releaseFile(bf);
        twice.applyWriteThrough(b2, "wr.bin", 16, 16, 0, &payload, oid, 1_000);
    }
    f1.mu.lockUncancelable(std.testing.io);
    const w1 = f1.writes;
    const seq1 = f1.write_seq;
    f1.mu.unlock(std.testing.io);
    f2.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(w1, f2.writes);
    try std.testing.expectEqual(seq1, f2.write_seq);
    f2.mu.unlock(std.testing.io);
    try std.testing.expect(once.hasPiece(f1, 0, 1_000) == twice.hasPiece(f2, 0, 1_000));
}

// Twice-vs-once idempotency proof for fills: second `beginFill` returns `.filled`
// and leaves bits, sidecar, and cached bytes identical to a single fill.
test "a piece filled twice ends in the same state as filled once" {
    const gpa = std.testing.allocator;
    var ob1: [128]u8 = undefined;
    var cb1: [128]u8 = undefined;
    var ob2: [128]u8 = undefined;
    var cb2: [128]u8 = undefined;
    const origin_1 = try sys.scratchDir(&ob1, "modelfs-o-fill-once");
    defer sys.deleteTree(std.testing.io, origin_1);
    const cache_1 = try sys.scratchDir(&cb1, "modelfs-c-fill-once");
    defer sys.deleteTree(std.testing.io, cache_1);
    const origin_2 = try sys.scratchDir(&ob2, "modelfs-o-fill-twice");
    defer sys.deleteTree(std.testing.io, origin_2);
    const cache_2 = try sys.scratchDir(&cb2, "modelfs-c-fill-twice");
    defer sys.deleteTree(std.testing.io, cache_2);

    var once = Store.init(gpa, std.testing.io, origin_1, cache_1, 16);
    defer once.deinit();
    var twice = Store.init(gpa, std.testing.io, origin_2, cache_2, 16);
    defer twice.deinit();
    try std.testing.expectEqual(@as(i32, 0), once.ensureLayout());
    try std.testing.expectEqual(@as(i32, 0), twice.ensureLayout());

    const content = "0123456789abcdef";
    const f1 = try once.get("fill.bin", 64, sys.monoSec(std.testing.io));
    defer once.releaseFile(f1);
    const f2 = try twice.get("fill.bin", 64, sys.monoSec(std.testing.io));
    defer twice.releaseFile(f2);

    // Once...
    try std.testing.expect((try once.beginFill(f1, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expectEqual(@as(i32, 0), once.completeFill(f1, 0, content, null, sys.monoSec(std.testing.io)));

    // Second claim must answer `.filled` (dedup for retried fetches).
    try std.testing.expect((try twice.beginFill(f2, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expectEqual(@as(i32, 0), twice.completeFill(f2, 0, content, null, sys.monoSec(std.testing.io)));
    try std.testing.expect((try twice.beginFill(f2, 0, sys.monoSec(std.testing.io))) == .filled);

    try std.testing.expect(once.hasPiece(f1, 0, sys.monoSec(std.testing.io)));
    try std.testing.expect(twice.hasPiece(f2, 0, sys.monoSec(std.testing.io)));

    var mbuf1: [c.PATH_MAX]u8 = undefined;
    var mbuf2: [c.PATH_MAX]u8 = undefined;
    const meta1 = try once.cacheMetaPath(&mbuf1, "fill.bin");
    const meta2 = try twice.cacheMetaPath(&mbuf2, "fill.bin");
    var blob1: [4096]u8 = undefined;
    var blob2: [4096]u8 = undefined;
    const side1 = try sys.readFileBuf(&blob1, meta1);
    const side2 = try sys.readFileBuf(&blob2, meta2);
    try std.testing.expectEqualSlices(u8, side1, side2);

    var dbuf1: [content.len]u8 = undefined;
    var dbuf2: [content.len]u8 = undefined;
    try std.testing.expectEqual(@as(isize, content.len), once.readCache(f1, &dbuf1, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqual(@as(isize, content.len), twice.readCache(f2, &dbuf2, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualStrings(&dbuf1, &dbuf2);
}

// Twice-vs-once proof for `copyIntoCache`: repeated copy converges on identical persisted state.
test "write-through copied twice marks the same pieces as one copy" {
    const gpa = std.testing.allocator;
    var ob1: [128]u8 = undefined;
    var cb1: [128]u8 = undefined;
    var ob2: [128]u8 = undefined;
    var cb2: [128]u8 = undefined;
    const origin_1 = try sys.scratchDir(&ob1, "modelfs-o-wt-once");
    defer sys.deleteTree(std.testing.io, origin_1);
    const cache_1 = try sys.scratchDir(&cb1, "modelfs-c-wt-once");
    defer sys.deleteTree(std.testing.io, cache_1);
    const origin_2 = try sys.scratchDir(&ob2, "modelfs-o-wt-twice");
    defer sys.deleteTree(std.testing.io, origin_2);
    const cache_2 = try sys.scratchDir(&cb2, "modelfs-c-wt-twice");
    defer sys.deleteTree(std.testing.io, cache_2);

    var once = Store.init(gpa, std.testing.io, origin_1, cache_1, 16);
    defer once.deinit();
    var twice = Store.init(gpa, std.testing.io, origin_2, cache_2, 16);
    defer twice.deinit();
    try std.testing.expectEqual(@as(i32, 0), once.ensureLayout());
    try std.testing.expectEqual(@as(i32, 0), twice.ensureLayout());

    const chunk = "abcdefghijklmnop";
    const f1 = try once.get("wt.bin", 32, sys.monoSec(std.testing.io));
    defer once.releaseFile(f1);
    const f2 = try twice.get("wt.bin", 32, sys.monoSec(std.testing.io));
    defer twice.releaseFile(f2);

    try std.testing.expect(once.copyIntoCache(f1, 0, chunk));

    // Retry of identical bytes returns true (marks kept, no fallback to origin).
    try std.testing.expect(twice.copyIntoCache(f2, 0, chunk));
    try std.testing.expect(twice.copyIntoCache(f2, 0, chunk));

    try std.testing.expect(once.hasPiece(f1, 0, sys.monoSec(std.testing.io)));
    try std.testing.expect(twice.hasPiece(f2, 0, sys.monoSec(std.testing.io)));
    try std.testing.expect(!twice.hasPiece(f2, 1, sys.monoSec(std.testing.io)));

    // Generation must match one copy: a retry must not bump writes again.
    f1.mu.lockUncancelable(std.testing.io);
    const w_once = f1.writes;
    f1.mu.unlock(std.testing.io);
    f2.mu.lockUncancelable(std.testing.io);
    const w_twice = f2.writes;
    f2.mu.unlock(std.testing.io);
    try std.testing.expectEqual(w_once, w_twice);
    try std.testing.expectEqual(@as(u64, 1), w_once);

    var mbuf1: [c.PATH_MAX]u8 = undefined;
    var mbuf2: [c.PATH_MAX]u8 = undefined;
    const meta1 = try once.cacheMetaPath(&mbuf1, "wt.bin");
    const meta2 = try twice.cacheMetaPath(&mbuf2, "wt.bin");
    var blob1: [4096]u8 = undefined;
    var blob2: [4096]u8 = undefined;
    const side1 = try sys.readFileBuf(&blob1, meta1);
    const side2 = try sys.readFileBuf(&blob2, meta2);
    try std.testing.expectEqualSlices(u8, side1, side2);
}

test "write-through overwrite of a marked piece still lands the new bytes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wt-ovw");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wt-ovw");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var first: [16]u8 = undefined;
    @memset(&first, 0xAA);
    var next: [16]u8 = undefined;
    @memset(&next, 0xBB);

    const f = try st.get("ovw.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.copyIntoCache(f, 0, &first));
    try std.testing.expect(st.copyIntoCache(f, 0, &next));
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));

    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &next, &rd);

    // Overwrite with different bytes is not a retry: must bump `writes` (forcing origin
    // fills) and update the stored digest for verification/manifest publish.
    f.mu.lockUncancelable(std.testing.io);
    const w = f.writes;
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(u64, 2), w);
    const expect = st.expectedHash(f, 0, 0);
    var want: [piece.digest_len]u8 = undefined;
    piece.digest(&next, &want);
    try std.testing.expect(expect != null);
    try std.testing.expectEqualSlices(u8, &want, &expect.?);
}

// Second `punchPiece` on an already-punched piece must be a no-op (no punch, save, or stat bump).
test "a punched piece punched again stays culled with nothing rewritten" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pp-twice");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pp-twice");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Virtual clock: fill at `t0`, punch an hour later.
    const t0: i64 = 20_000;

    const f = try st.get("punch.bin", 64, t0);
    defer st.releaseFile(f);
    try std.testing.expect((try st.beginFill(f, 0, t0)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0));

    try std.testing.expect(st.punchPiece(f, 0, t0 + 3600));

    var mbuf: [c.PATH_MAX]u8 = undefined;
    const meta = try st.cacheMetaPath(&mbuf, "punch.bin");
    var before: [4096]u8 = undefined;
    var after: [4096]u8 = undefined;
    const side_before = try sys.readFileBuf(&before, meta);

    try std.testing.expect(!st.punchPiece(f, 0, t0 + 3600));
    try std.testing.expect(!st.hasPiece(f, 0, t0 + 3600));

    const side_after = try sys.readFileBuf(&after, meta);
    try std.testing.expectEqualSlices(u8, side_before, side_after);
    try std.testing.expectEqual(@as(u32, 1), st.stats.pieces_culled.load(.monotonic));
}

// Repeated pin/unpin must converge idempotently (pin twice -> one marker; unpin twice -> 0).
test "pin and unpin run twice converge on the one-marker state" {
    const gpa: std.mem.Allocator = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pin-twice");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pin-twice");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const pp = try st.cachePinPath(&pbuf, "m.bin");
    var zbuf: [c.PATH_MAX]u8 = undefined;
    const pp_z = try sys.toZ(&zbuf, std.mem.span(pp));
    var stat: c.struct_stat = undefined;

    // Pin twice: both runs succeed and the same single marker answers.
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", true));
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", true));
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(pp_z, &stat));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @intCast(stat.st_size)));
    try std.testing.expect(st.pinExists("m.bin"));

    // Unpin twice: second ENOENT converges to 0.
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", false));
    try std.testing.expect(sys.statPath(pp_z, &stat) != 0);
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", false));
    try std.testing.expect(!st.pinExists("m.bin"));
}

// FUSE retry idempotency for `unlinkOrigin`: ENOENT returns 0 and still drops
// cache artifacts (prevents same-size recreate resurrecting stale bits); dirs keep EISDIR.
test "unlinkOrigin twice matches once, and a retry after origin-only unlink still drops cache" {
    const gpa = std.testing.allocator;
    var ob1: [128]u8 = undefined;
    var cb1: [128]u8 = undefined;
    var ob2: [128]u8 = undefined;
    var cb2: [128]u8 = undefined;
    const origin_1 = try sys.scratchDir(&ob1, "modelfs-o-ul-once");
    defer sys.deleteTree(std.testing.io, origin_1);
    const cache_1 = try sys.scratchDir(&cb1, "modelfs-c-ul-once");
    defer sys.deleteTree(std.testing.io, cache_1);
    const origin_2 = try sys.scratchDir(&ob2, "modelfs-o-ul-twice");
    defer sys.deleteTree(std.testing.io, origin_2);
    const cache_2 = try sys.scratchDir(&cb2, "modelfs-c-ul-twice");
    defer sys.deleteTree(std.testing.io, cache_2);

    var once = Store.init(gpa, std.testing.io, origin_1, cache_1, 16);
    defer once.deinit();
    var twice = Store.init(gpa, std.testing.io, origin_2, cache_2, 16);
    defer twice.deinit();
    try std.testing.expectEqual(@as(i32, 0), once.ensureLayout());
    try std.testing.expectEqual(@as(i32, 0), twice.ensureLayout());

    const content = "0123456789abcdef";
    const now = sys.monoSec(std.testing.io);
    var op1: [c.PATH_MAX]u8 = undefined;
    var op2: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try once.originPath(&op1, "gone.bin"), content));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try twice.originPath(&op2, "gone.bin"), content));

    const f1 = try once.get("gone.bin", content.len, now);
    defer once.releaseFile(f1);
    const f2 = try twice.get("gone.bin", content.len, now);
    defer twice.releaseFile(f2);
    try std.testing.expect((try once.beginFill(f1, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), once.completeFill(f1, 0, content, null, now));
    try std.testing.expect((try twice.beginFill(f2, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), twice.completeFill(f2, 0, content, null, now));
    try std.testing.expectEqual(@as(i32, 0), once.setPin("gone.bin", true));
    try std.testing.expectEqual(@as(i32, 0), twice.setPin("gone.bin", true));

    try std.testing.expectEqual(@as(i32, 0), once.unlinkOrigin("gone.bin"));
    try std.testing.expectEqual(@as(i32, 0), twice.unlinkOrigin("gone.bin"));
    // FUSE retry: name already gone must return 0, not ENOENT.
    try std.testing.expectEqual(@as(i32, 0), twice.unlinkOrigin("gone.bin"));

    var stbuf: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(try once.originPath(&op1, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try twice.originPath(&op2, "gone.bin"), &stbuf) != 0);
    var mb1: [c.PATH_MAX]u8 = undefined;
    var mb2: [c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.statPath(try once.cacheMetaPath(&mb1, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try twice.cacheMetaPath(&mb2, "gone.bin"), &stbuf) != 0);
    var db1: [c.PATH_MAX]u8 = undefined;
    var db2: [c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.statPath(try once.cacheDataPath(&db1, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try twice.cacheDataPath(&db2, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(!once.pinExists("gone.bin"));
    try std.testing.expect(!twice.pinExists("gone.bin"));

    // Crash window (origin unlinked, `forget` skipped): retry must still drop sidecar.
    var ob3: [128]u8 = undefined;
    var cb3: [128]u8 = undefined;
    const origin_3 = try sys.scratchDir(&ob3, "modelfs-o-ul-retry");
    defer sys.deleteTree(std.testing.io, origin_3);
    const cache_3 = try sys.scratchDir(&cb3, "modelfs-c-ul-retry");
    defer sys.deleteTree(std.testing.io, cache_3);
    var retry = Store.init(gpa, std.testing.io, origin_3, cache_3, 16);
    defer retry.deinit();
    try std.testing.expectEqual(@as(i32, 0), retry.ensureLayout());
    var op3: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try retry.originPath(&op3, "gone.bin"), content));
    const f3 = try retry.get("gone.bin", content.len, now);
    defer retry.releaseFile(f3);
    try std.testing.expect((try retry.beginFill(f3, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), retry.completeFill(f3, 0, content, null, now));
    try std.testing.expect(retry.hasPiece(f3, 0, now));
    try std.testing.expectEqual(@as(i32, 0), c.unlink(try retry.originPath(&op3, "gone.bin")));
    var mb3: [c.PATH_MAX]u8 = undefined;
    const meta3 = try retry.cacheMetaPath(&mb3, "gone.bin");
    try std.testing.expect(sys.statPath(meta3, &stbuf) == 0);
    try std.testing.expectEqual(@as(i32, 0), retry.unlinkOrigin("gone.bin"));
    try std.testing.expect(sys.statPath(meta3, &stbuf) != 0);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try retry.originPath(&op3, "gone.bin"), content));
    const f4 = try retry.get("gone.bin", content.len, now);
    defer retry.releaseFile(f4);
    try std.testing.expectEqual(@as(u32, 0), f4.bits.filled());

    // Directory at target stays EISDIR (only already-gone ENOENT converges).
    try std.testing.expectEqual(@as(i32, 0), once.mkdirOrigin("subdir", 0o755));
    try std.testing.expectEqual(@as(i32, -c.EISDIR), once.unlinkOrigin("subdir"));
}

// FUSE retry idempotency for `renameOrigin` (including `RENAME_EXCHANGE` replay
// convergence and dropping both names' sidecars on ENOENT retry).
test "renameOrigin EXCHANGE twice matches once, distinct second exchange still swaps" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rn-repro");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rn-repro");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    var oa: [c.PATH_MAX]u8 = undefined;
    var obuf: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "a.bin"), "AAA"));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&obuf, "b.bin"), "BBB"));
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", c.RENAME_EXCHANGE));
    var rb: [4]u8 = undefined;
    try std.testing.expectEqualStrings("BBB", try sys.readFileBuf(&rb, try st.originPath(&oa, "a.bin")));
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", c.RENAME_EXCHANGE));
    try std.testing.expectEqualStrings("BBB", try sys.readFileBuf(&rb, try st.originPath(&oa, "a.bin")));
    try std.testing.expectEqualStrings("AAA", try sys.readFileBuf(&rb, try st.originPath(&obuf, "b.bin")));
    // Replacing `a.bin` (new inode) makes the next exchange distinct, not a replay.
    try std.testing.expectEqual(@as(i32, 0), st.unlinkOrigin("a.bin"));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "a.bin"), "CCCC"));
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", c.RENAME_EXCHANGE));
    try std.testing.expectEqualStrings("AAA", try sys.readFileBuf(&rb, try st.originPath(&oa, "a.bin")));
    try std.testing.expectEqualStrings("CCCC", try sys.readFileBuf(&rb, try st.originPath(&obuf, "b.bin")));
}

test "renameOrigin on a retry after origin-only rename still drops cache" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rn-retry");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rn-retry");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const content = "0123456789abcdef";
    const now = sys.monoSec(std.testing.io);
    var oa: [c.PATH_MAX]u8 = undefined;
    var obuf: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "a.bin"), content));
    const f = try st.get("a.bin", content.len, now);
    defer st.releaseFile(f);
    try std.testing.expect((try st.beginFill(f, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, content, null, now));
    try std.testing.expect(st.hasPiece(f, 0, now));

    // First attempt's origin step, then crash before forget.
    try std.testing.expectEqual(@as(i32, 0), c.rename(try st.originPath(&oa, "a.bin"), try st.originPath(&obuf, "b.bin")));
    var ma: [c.PATH_MAX]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&ma, "a.bin"), &stbuf) == 0);

    // ENOENT retry after completed origin rename returns 0 and still drops both sidecars.
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", 0));
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&ma, "a.bin"), &stbuf) != 0);
    var mb: [c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&mb, "b.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try st.originPath(&oa, "a.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try st.originPath(&obuf, "b.bin"), &stbuf) == 0);

    const f2 = try st.get("b.bin", content.len, now);
    defer st.releaseFile(f2);
    try std.testing.expectEqual(@as(u32, 0), f2.bits.filled());

    // Twice-vs-once: rename + retry matches single rename (origin layout and empty cache).
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "c.bin"), content));
    const f3 = try st.get("c.bin", content.len, now);
    defer st.releaseFile(f3);
    try std.testing.expect((try st.beginFill(f3, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f3, 0, content, null, now));
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("c.bin", "d.bin", 0));
    // A retry of the same rename matches one run: success, not ENOENT.
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("c.bin", "d.bin", 0));
    // A genuinely missing source with no destination stays ENOENT.
    try std.testing.expectEqual(@as(i32, -c.ENOENT), st.renameOrigin("missing.bin", "also-missing.bin", 0));
    // `RENAME_NOREPLACE` with missing source and existing destination must NOT converge
    // to 0 (existing destination is a collision, not proof a prior rename succeeded).
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "kept.bin"), "KEEP"));
    try std.testing.expectEqual(@as(i32, -c.ENOENT), st.renameOrigin("missing.bin", "kept.bin", c.RENAME_NOREPLACE));
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(try st.originPath(&oa, "kept.bin"), &stbuf));
    try std.testing.expect(sys.statPath(try st.originPath(&oa, "c.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try st.originPath(&obuf, "d.bin"), &stbuf) == 0);
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&ma, "c.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&mb, "d.bin"), &stbuf) != 0);
}

test "mkdirOrigin twice matches once, and a file at that name stays EEXIST" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-mkdir-twice");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-mkdir-twice");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    try std.testing.expectEqual(@as(i32, 0), st.mkdirOrigin("sub", 0o755));
    // FUSE retry: existing dir returns 0, not EEXIST.
    try std.testing.expectEqual(@as(i32, 0), st.mkdirOrigin("sub", 0o755));

    var stbuf: c.struct_stat = undefined;
    var pb: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(try st.originPath(&pb, "sub"), &stbuf));
    try std.testing.expect((stbuf.st_mode & c.S_IFMT) == c.S_IFDIR);

    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&pb, "file.bin"), "x"));
    try std.testing.expectEqual(@as(i32, -c.EEXIST), st.mkdirOrigin("file.bin", 0o755));
}

test "rmdirOrigin twice matches once, a file stays ENOTDIR, nonempty stays ENOTEMPTY" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rmdir-twice");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rmdir-twice");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    try std.testing.expectEqual(@as(i32, 0), st.mkdirOrigin("sub", 0o755));
    try std.testing.expectEqual(@as(i32, 0), st.rmdirOrigin("sub"));
    // FUSE retry: missing dir returns 0, not ENOENT.
    try std.testing.expectEqual(@as(i32, 0), st.rmdirOrigin("sub"));

    var stbuf: c.struct_stat = undefined;
    var pb: [c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.lstatPath(try st.originPath(&pb, "sub"), &stbuf) != 0);

    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&pb, "file.bin"), "x"));
    try std.testing.expectEqual(@as(i32, -c.ENOTDIR), st.rmdirOrigin("file.bin"));

    try std.testing.expectEqual(@as(i32, 0), st.mkdirOrigin("full", 0o755));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&pb, "full/x.bin"), "x"));
    try std.testing.expectEqual(@as(i32, -c.ENOTEMPTY), st.rmdirOrigin("full"));

    // FUSE "/" is the origin root. Removing it would delete the export.
    try std.testing.expectEqual(@as(i32, -c.EBUSY), st.rmdirOrigin(""));
}

test "punchPiece refuses pinned and freshly accessed entries" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pp-gates");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pp-gates");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Virtual clock: entry born at `t0`; every check samples an exact instant.
    const t0: i64 = 30_000;

    const f = try st.get("gated.bin", 64, t0);
    defer st.releaseFile(f);
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(0);
    f.mu.unlock(std.testing.io);

    // A pinned piece must survive culling no matter how idle it sits.
    try std.testing.expectEqual(@as(i32, 0), st.setPin("gated.bin", true));
    try std.testing.expect(!st.punchPiece(f, 0, t0 + 3600));
    try std.testing.expect(st.hasPiece(f, 0, t0 + 3600));
    try std.testing.expectEqual(@as(i32, 0), st.setPin("gated.bin", false));

    // Exact virtual recency boundary: guarded 1 s before `recency_secs` closes, culled at the edge.
    const touched = t0 + 3600;
    _ = st.hasPiece(f, 0, touched);
    try std.testing.expect(!st.punchPiece(f, 0, touched + Store.recency_secs - 1));

    // Past the window with nothing held, the same piece culls normally.
    try std.testing.expect(st.punchPiece(f, 0, touched + Store.recency_secs));
}

test "cullOne punches the least recently used live entry first" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-lru");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-lru");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Virtual stamps pin LRU ordering (`last_access`, never map iteration order).
    const t0 = sys.monoSec(std.testing.io);
    {
        // `old.bin` born an hour before `new.bin`.
        const old = try st.get("old.bin", 16, t0);
        const new = try st.get("new.bin", 16, t0 + 60);
        old.mu.lockUncancelable(std.testing.io);
        old.bits.set(0);
        old.mu.unlock(std.testing.io);
        new.mu.lockUncancelable(std.testing.io);
        new.bits.set(0);
        new.mu.unlock(std.testing.io);
        st.releaseFile(old);
        st.releaseFile(new);
    }
    const now = t0 + 60 + Store.recency_secs;
    try std.testing.expect(st.cullOne(now));

    {
        const old = st.lookupRef("old.bin").?;
        defer st.releaseFile(old);
        const new = st.lookupRef("new.bin").?;
        defer st.releaseFile(new);
        old.mu.lockUncancelable(std.testing.io);
        const old_punched = !old.bits.get(0);
        old.mu.unlock(std.testing.io);
        new.mu.lockUncancelable(std.testing.io);
        const new_kept = new.bits.get(0);
        new.mu.unlock(std.testing.io);
        try std.testing.expect(old_punched);
        try std.testing.expect(new_kept);
    }

    // Next round drains the newer entry oldest-first.
    try std.testing.expect(st.cullOne(now));
    const new2 = st.lookupRef("new.bin").?;
    defer st.releaseFile(new2);
    new2.mu.lockUncancelable(std.testing.io);
    const new_punched = !new2.bits.get(0);
    new2.mu.unlock(std.testing.io);
    try std.testing.expect(new_punched);
}

test "cullOne breaks equal-recency ties by rel bytes, not map order" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-lru-tie");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-lru-tie");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Identical stamps break ties by `rel` bytes ("a.bin" before "b.bin"), not insert order.
    const t0 = sys.monoSec(std.testing.io);
    for ([_][]const u8{ "b.bin", "a.bin" }) |rel| {
        // Both entries share exact stamp `t0`.
        const f = try st.get(rel, 16, t0);
        f.mu.lockUncancelable(std.testing.io);
        f.bits.set(0);
        f.mu.unlock(std.testing.io);
        st.releaseFile(f);
    }

    const now = t0 + Store.recency_secs;
    try std.testing.expect(st.cullOne(now));
    {
        const a = st.lookupRef("a.bin").?;
        defer st.releaseFile(a);
        const b = st.lookupRef("b.bin").?;
        defer st.releaseFile(b);
        a.mu.lockUncancelable(std.testing.io);
        const a_punched = !a.bits.get(0);
        a.mu.unlock(std.testing.io);
        b.mu.lockUncancelable(std.testing.io);
        const b_kept = b.bits.get(0);
        b.mu.unlock(std.testing.io);
        try std.testing.expect(a_punched);
        try std.testing.expect(b_kept);
    }

    try std.testing.expect(st.cullOne(now));
    {
        const b = st.lookupRef("b.bin").?;
        defer st.releaseFile(b);
        b.mu.lockUncancelable(std.testing.io);
        const b_punched = !b.bits.get(0);
        b.mu.unlock(std.testing.io);
        try std.testing.expect(b_punched);
    }
    // Every live candidate drained: nothing left to punch.
    try std.testing.expect(!st.cullOne(now));
}

/// Writes a `meta/*.pieces` sidecar marking `filled` pieces as cached.
fn writeFilledSidecar(st: *Store, rel: []const u8, size: u64, filled: []const u32) !void {
    var bits = try piece.Bitfield.init(std.testing.allocator, piece.count(size, st.piece_size));
    defer bits.deinit(std.testing.allocator);
    for (filled) |i| bits.set(i);
    const blob_mem = try std.testing.allocator.alloc(u8, bits.encodedLen());
    defer std.testing.allocator.free(blob_mem);
    const blob = try bits.encodeTo(st.piece_size, size, blob_mem);
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, rel);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileNoFollow(mp, blob));
}

test "punchDisk refuses a rel owned by a live entry" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-live");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-live");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Disk-only victim hydrated into a live entry before `punchDisk` runs must be
    // skipped (rechecking map membership prevents punching behind live bits).
    const pattern = "0123456789abcdef";
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "live.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    try writeFilledSidecar(&st, "live.bin", pattern.len, &.{0});

    const f = try st.get("live.bin", pattern.len, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(!st.punchDisk("live.bin"));

    var rb: [16]u8 = undefined;
    const got = sys.readFileBuf(&rb, dp) catch return error.ReadFailed;
    try std.testing.expectEqualStrings(pattern, got);
}

test "punchDisk punches an orphaned rel and publishes cleared bits" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-orph");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-orph");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const pattern = "0123456789abcdef";
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "orph.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    try writeFilledSidecar(&st, "orph.bin", pattern.len, &.{0});

    const e0 = st.purgeEpochLocked("orph.bin");
    try std.testing.expect(st.punchDisk("orph.bin"));
    try std.testing.expectEqual(e0 + 1, st.purgeEpochLocked("orph.bin"));
    // Successful disk punch increments `stats.pieces_culled`.
    try std.testing.expectEqual(@as(u64, 1), st.stats.pieces_culled.load(.monotonic));

    // Sidecar rewrite precedes epoch bump, so a fresh load sees post-punch bits.
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "orph.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var decoded = try piece.Bitfield.decode(gpa, blob, st.piece_size, pattern.len);
    defer decoded.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), decoded.filled());

    const f = try st.get("orph.bin", pattern.len, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(!f.bits.get(0));
}

test "punchDisk preserves identity for surviving pieces across restart" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-id");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-id");
    defer sys.deleteTree(std.testing.io, cache_d);

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 123, .ino = 7, .known = true };
    const id2 = OriginId{ .mtime_sec = 100, .mtime_nsec = 124, .ino = 7, .known = true };
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        const f = try st.getIdentified("kept.bin", 32, id1, t0);
        defer st.releaseFile(f);
        for (0..2) |i| {
            const idx: u32 = @intCast(i);
            try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, idx, t0)).len);
            try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, idx, "0123456789abcdef", null, t0));
        }
    }
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expect(st.punchDisk("kept.bin"));
        var loaded = try st.loadBits("kept.bin", 32, id1);
        defer loaded.bits.deinit(gpa);
        try std.testing.expect(OriginId.eql(id1, loaded.id));
        try std.testing.expect(!loaded.discarded);
        try std.testing.expect(loaded.bits.get(0));
        try std.testing.expect(!loaded.bits.get(1));
    }
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        const f = try st.getIdentified("kept.bin", 32, id2, t0);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
        try std.testing.expect(OriginId.eql(id2, f.origin_id));
    }
}

test "punchDisk reclaims a data file no sidecar vouches for" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-void");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-void");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Crash-before-first-save orphan (allocated data blocks, no sidecar): must be
    // reclaimed via `punchDiskUnclaimed` rather than stranding watermarks forever.
    const pattern = "0123456789abcdef0123456789abcdef";
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "orphan.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));

    // Live map entry is still refused even with empty bits.
    const kept = try st.get("kept.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(kept);
    var kb: [c.PATH_MAX]u8 = undefined;
    const kp = try st.cacheDataPath(&kb, "kept.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(kp, pattern[0..16]));
    try std.testing.expect(!st.punchDisk("kept.bin"));

    const e0 = st.purgeEpochLocked("orphan.bin");
    try std.testing.expect(st.punchDisk("orphan.bin"));
    try std.testing.expectEqual(e0 + 1, st.purgeEpochLocked("orphan.bin"));
    try std.testing.expectEqual(@as(u64, 1), st.stats.pieces_culled.load(.monotonic));

    // Cleared sidecar persisted durably under real geometry; fresh load starts empty.
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "orphan.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var decoded = try piece.Bitfield.decode(gpa, blob, st.piece_size, pattern.len);
    defer decoded.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), decoded.filled());

    // `KEEP_SIZE` punch leaves zero-block skeleton so later `walkData` scans skip it.
    var sb: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(dp, &sb) == 0);
    try std.testing.expectEqual(@as(u64, pattern.len), @as(u64, @intCast(sb.st_size)));
}

test "punchDisk recreates a pruned meta parent for a disk victim with bits" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-pruned");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-pruned");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Disk victim in a subdir whose `meta/<subdir>` parent was pruned: the
    // durable cleared-sidecar write must recreate the parent (like
    // `punchDiskUnclaimed`) instead of stranding bytes on ENOENT every round.
    const pattern = "0123456789abcdef";
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "sub/victim.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(std.mem.span(dp)), 0o755));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    var mb0: [c.PATH_MAX]u8 = undefined;
    const mp0 = try st.cacheMetaPath(&mb0, "sub/victim.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(std.mem.span(mp0)), 0o755));
    try writeFilledSidecar(&st, "sub/victim.bin", pattern.len, &.{0});
    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "sub/victim.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.unlink(mp));
    var pb: [c.PATH_MAX]u8 = undefined;
    const parent_z = try sys.toZ(&pb, sys.parentOf(std.mem.span(mp)));
    try std.testing.expectEqual(@as(i32, 0), sys.rmdir(parent_z));

    try std.testing.expect(st.punchDisk("sub/victim.bin"));
    try std.testing.expectEqual(@as(u64, 1), st.stats.pieces_culled.load(.monotonic));
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var decoded = try piece.Bitfield.decode(gpa, blob, st.piece_size, pattern.len);
    defer decoded.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), decoded.filled());
}

test "punchDisk reclaims a data file whose sidecar names another geometry" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-grid");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-grid");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Stale grid (`--piece` changed): `decode` resets marks, so file is reclaimable.
    const pattern = "0123456789abcdef";
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "stale.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    try writeFilledSidecar(&st, "stale.bin", 4 * 1024 * 1024, &.{0});

    try std.testing.expect(st.punchDisk("stale.bin"));

    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "stale.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var decoded = try piece.Bitfield.decode(gpa, blob, st.piece_size, pattern.len);
    defer decoded.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), decoded.filled());
}

test "readServed answers from origin once the entry is dead" {
    // Dead entry (raced `forget`) must route reads to origin instead of sparse cache holes.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rsrv-dead");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rsrv-dead");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Distinct origin vs cache bytes reveal which tier served the read.
    const origin_pattern = "origin-bytes!!!";
    const cache_pattern = "cacheD..bytes..";
    var zbuf: [192]u8 = undefined;
    var fbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&zbuf, "{s}/dead.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fbuf, fp), ""));
    try std.testing.expectEqual(@as(isize, @intCast(origin_pattern.len)), st.originPwrite("dead.bin", origin_pattern, 0));
    const f = try st.get("dead.bin", origin_pattern.len, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    var cached: [cache_pattern.len]u8 = undefined;
    @memcpy(&cached, cache_pattern);
    try std.testing.expectEqual(@as(isize, @intCast(cache_pattern.len)), st.readCache(f, &cached, 0, sys.monoSec(std.testing.io)));

    // The forget that raced the hydration evicts the entry and marks it dead.
    st.forget("dead.bin");

    var rd: [origin_pattern.len]u8 = undefined;
    const n = st.readServed(f, &rd, 0, sys.monoSec(std.testing.io), null);
    try std.testing.expectEqual(@as(isize, @intCast(rd.len)), n);
    try std.testing.expectEqualStrings(origin_pattern, &rd);
}

test "readServed falls back to origin when the cache tier cannot answer" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rsrv");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rsrv");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const pattern = "0123456789abcdef";
    var zbuf: [192]u8 = undefined;
    var fbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&zbuf, "{s}/fb.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fbuf, fp), ""));
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), st.originPwrite("fb.bin", pattern, 0));
    const f = try st.get("fb.bin", pattern.len, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);

    // Park a directory at the cache data path (EISDIR on open): warm reads must
    // fall back to origin rather than failing with EIO while origin is healthy.
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "fb.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(dp), 0o755));

    var rb: [16]u8 = undefined;
    // Suppress expected fallback warning for this scope.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    const n = st.readServed(f, &rb, 0, sys.monoSec(std.testing.io), null);
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), n);
    try std.testing.expectEqualStrings(pattern, rb[0..pattern.len]);

    // Raw `readCache` still surfaces the cache errno directly.
    try std.testing.expect(st.readCache(f, &rb, 0, sys.monoSec(std.testing.io)) < 0);
}

test "readServed takes origin for the tail past the u32 piece-index clamp" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-untracked");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-untracked");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Piece size 1 past `maxInt(u32)` (`count()` clamp): untracked tail must read origin, not cache holes.
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 1);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const tail_off: u64 = std.math.maxInt(u32);
    const pattern = "UNTRACKED_TAIL!";
    var zbuf: [192]u8 = undefined;
    var fbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&zbuf, "{s}/tail.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fbuf, fp), ""));
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), st.originPwrite("tail.bin", pattern, tail_off));

    // Small bitfield + raised `file.size` triggers `rangeTracked` without a 512 MiB sidecar.
    const f = try st.get("tail.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    f.mu.lockUncancelable(std.testing.io);
    f.size = tail_off + pattern.len;
    f.mu.unlock(std.testing.io);

    var rb: [16]u8 = undefined;
    const n = st.readServed(f, rb[0..pattern.len], tail_off, sys.monoSec(std.testing.io), null);
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), n);
    try std.testing.expectEqualStrings(pattern, rb[0..pattern.len]);
}

test "considerIdle keeps a bounded oldest-first sample" {
    const gpa = std.testing.allocator;
    var dummy_bits = try piece.Bitfield.init(gpa, 1);
    defer dummy_bits.deinit(gpa);
    var rels: [Store.idle_sample_cap + 1][8]u8 = undefined;
    var files: [Store.idle_sample_cap + 1]Store.Cached = undefined;
    var i: usize = 0;
    while (i < files.len) : (i += 1) {
        const name = try std.mem.print(&rels[i], "f{d:0>2}", .{i});
        files[i] = .{
            .rel = name,
            .size = 1,
            .bits = dummy_bits,
        };
        files[i].refs.store(1, .monotonic);
    }
    var cands: [Store.idle_sample_cap]Store.IdleCand = undefined;
    var count: usize = 0;
    // Scrambled arrival (`at = 100+i`, `f00` oldest); extra younger file must be excluded.
    i = files.len;
    while (i > 0) {
        i -= 1;
        const f = &files[i];
        const at: i64 = @intCast(100 + i);
        _ = f.refs.fetchAdd(1, .monotonic);
        if (!Store.considerIdle(&cands, &count, f, at))
            _ = f.refs.fetchSub(1, .monotonic);
    }
    try std.testing.expectEqual(Store.idle_sample_cap, count);
    try std.testing.expectEqualStrings("f00", cands[0].f.rel);
    try std.testing.expectEqual(@as(i64, 100), cands[0].at);
    try std.testing.expectEqualStrings("f31", cands[count - 1].f.rel);
    // The extra file (f32) lost the sample: refs back to the birth pin.
    try std.testing.expectEqual(@as(u32, 1), files[Store.idle_sample_cap].refs.load(.monotonic));
    // Occupants keep the extra pin.
    try std.testing.expectEqual(@as(u32, 2), files[0].refs.load(.monotonic));
    // An even older candidate replaces the youngest and bubbles to the front.
    files[Store.idle_sample_cap].rel = try std.mem.print(&rels[Store.idle_sample_cap], "f-old", .{});
    _ = files[Store.idle_sample_cap].refs.fetchAdd(1, .monotonic);
    try std.testing.expect(Store.considerIdle(&cands, &count, &files[Store.idle_sample_cap], 50));
    try std.testing.expectEqualStrings("f-old", cands[0].f.rel);
    try std.testing.expectEqual(@as(i64, 50), cands[0].at);
    try std.testing.expectEqual(@as(u32, 1), files[Store.idle_sample_cap - 1].refs.load(.monotonic));
}

test "considerVictim keeps a bounded oldest-first sample" {
    var victims: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var count: usize = 0;
    // Fill the sample with at=10..17 in scrambled arrival order.
    const ats = [_]i64{ 13, 10, 16, 11, 17, 12, 15, 14 };
    for (ats, 0..) |at, i| {
        var nb: [32]u8 = undefined;
        const name = try std.mem.print(&nb, "f{d}.bin", .{i});
        Store.considerVictim(&victims, &count, name, at, 0);
    }
    try std.testing.expectEqual(Store.walk_sample_cap, count);
    for (&victims, 0..) |*v, i| {
        try std.testing.expectEqual(@as(i64, @intCast(10 + i)), v.at);
    }
    // An older candidate replaces the youngest and bubbles to the front...
    Store.considerVictim(&victims, &count, "old.bin", 5, 0);
    try std.testing.expectEqualStrings("old.bin", victims[0].rel[0..victims[0].len]);
    try std.testing.expectEqual(@as(i64, 5), victims[0].at);
    // ...and one younger than every entry is ignored outright.
    Store.considerVictim(&victims, &count, "young.bin", 99, 0);
    try std.testing.expectEqual(@as(i64, 16), victims[count - 1].at);

    // Equal timestamps tie-break by `rel.len` then `rel` bytes (independent of readdir order).
    var tv: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var tcount: usize = 0;
    for ([_][]const u8{ "z.bin", "b.bin", "aa.bin" }) |name| {
        Store.considerVictim(&tv, &tcount, name, 7, 0);
    }
    try std.testing.expectEqualStrings("b.bin", tv[0].rel[0..tv[0].len]);
    try std.testing.expectEqualStrings("z.bin", tv[1].rel[0..tv[1].len]);
    try std.testing.expectEqualStrings("aa.bin", tv[2].rel[0..tv[2].len]);
    var tv2: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var tcount2: usize = 0;
    for ([_][]const u8{ "aa.bin", "z.bin", "b.bin" }) |name| {
        Store.considerVictim(&tv2, &tcount2, name, 7, 0);
    }
    try std.testing.expectEqualStrings(tv[0].rel[0..tv[0].len], tv2[0].rel[0..tv2[0].len]);
    try std.testing.expectEqualStrings(tv[1].rel[0..tv[1].len], tv2[1].rel[0..tv2[1].len]);
    try std.testing.expectEqualStrings(tv[2].rel[0..tv[2].len], tv2[2].rel[0..tv2[2].len]);
}

test "walkData samples oldest-first disk-only files across subdirs" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-walk");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-walk");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Two nesting levels + old pinned file (skipped); created oldest-first with real
    // ctime gaps since victim order uses ctime (immune to backward mtime `utimensat`).
    var db: [256]u8 = undefined;
    const sub = try std.mem.print(&db, "{s}/data/gguf", .{cache_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sub, 0o755));
    const entries = [_]struct { rel: []const u8, age: i64 }{
        .{ .rel = "pinned.bin", .age = 400 },
        .{ .rel = "old.bin", .age = 300 },
        .{ .rel = "gguf/mid.bin", .age = 200 },
        .{ .rel = "new.bin", .age = 100 },
    };
    var zbuf: [c.PATH_MAX]u8 = undefined;
    for (entries) |e| {
        var fb: [320]u8 = undefined;
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, e.rel });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
        sys.sleepMs(std.testing.io, 5);
    }
    try std.testing.expectEqual(@as(i32, 0), st.setPin("pinned.bin", true));

    var rb: [c.PATH_MAX]u8 = undefined;
    const root = try sys.joinZ(&rb, cache_d, "data");
    var victims: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var count: usize = 0;
    st.walkData(std.mem.span(root), "", &victims, &count, 0);

    try std.testing.expectEqual(@as(usize, 3), count);
    const want = [_][]const u8{ "old.bin", "gguf/mid.bin", "new.bin" };
    for (want, 0..) |w, i| {
        try std.testing.expectEqualStrings(w, victims[i].rel[0..victims[i].len]);
        if (i > 0) try std.testing.expect(victims[i - 1].at <= victims[i].at);
    }
}

test "walkData keeps the oldest cap files when candidates exceed the sample" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-walkcap");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-walkcap");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // More candidates than `walk_sample_cap`: must sample the exact oldest 8 by ctime
    // (early `victimOlder` pruning before `store.mu`/`pinExists` must preserve sample).
    var zbuf: [c.PATH_MAX]u8 = undefined;
    const n: usize = Store.walk_sample_cap + 4;
    for (0..n) |i| {
        var fb: [320]u8 = undefined;
        var nb: [32]u8 = undefined;
        const name = try std.mem.print(&nb, "f{d:0>2}.bin", .{i});
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, name });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
        sys.sleepMs(std.testing.io, 5);
    }

    var rb: [c.PATH_MAX]u8 = undefined;
    const root = try sys.joinZ(&rb, cache_d, "data");
    var victims: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var count: usize = 0;
    st.walkData(std.mem.span(root), "", &victims, &count, 0);

    try std.testing.expectEqual(@as(usize, Store.walk_sample_cap), count);
    for (&victims, 0..) |*v, i| {
        var nb: [32]u8 = undefined;
        const want = try std.mem.print(&nb, "f{d:0>2}.bin", .{i});
        try std.testing.expectEqualStrings(want, v.rel[0..v.len]);
        if (i > 0) try std.testing.expect(victims[i - 1].at <= v.at);
    }
}

test "walkData never samples or descends planted symlinks" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-walk-link");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, "/unused", cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Real cached files plus planted file and dir symlinks escaping `data/`: both
    // symlinks must be invisible to `walkData` so `punchDisk` never escapes the cache.
    const entries = [_][]const u8{ "real.bin", "hidden/target.bin", "../outside/escaped.bin" };
    var zbuf: [c.PATH_MAX]u8 = undefined;
    for (entries) |e| {
        var fb: [320]u8 = undefined;
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, e });
        try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(fp), 0o755));
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
    }
    var lbuf: [c.PATH_MAX]u8 = undefined;
    var tbuf: [c.PATH_MAX]u8 = undefined;
    const sneaky = try std.mem.print(&lbuf, "{s}/data/sneaky.bin", .{cache_d});
    const target = try std.mem.print(&tbuf, "{s}/data/real.bin", .{cache_d});
    try std.testing.expect(c.symlink(try sys.toZ(&zbuf, target), try sys.toZ(&zbuf, sneaky)) == 0);
    const dirlink = try std.mem.print(&lbuf, "{s}/data/dirlink", .{cache_d});
    const outside = try std.mem.print(&tbuf, "{s}/outside", .{cache_d});
    try std.testing.expect(c.symlink(try sys.toZ(&zbuf, outside), try sys.toZ(&zbuf, dirlink)) == 0);

    var rb: [c.PATH_MAX]u8 = undefined;
    const root = try sys.joinZ(&rb, cache_d, "data");
    var victims: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var count: usize = 0;
    st.walkData(std.mem.span(root), "", &victims, &count, 0);

    try std.testing.expectEqual(@as(usize, 2), count);
    var saw_real = false;
    var saw_hidden = false;
    for (victims[0..count]) |v| {
        const got = v.rel[0..v.len];
        if (std.mem.eql(u8, got, "real.bin")) saw_real = true;
        if (std.mem.eql(u8, got, "hidden/target.bin")) saw_hidden = true;
        // Neither link may appear, in sampled or traversed form.
        try std.testing.expect(std.mem.find(u8, got, "sneaky") == null);
        try std.testing.expect(std.mem.find(u8, got, "dirlink") == null);
        try std.testing.expect(std.mem.find(u8, got, "escaped") == null);
    }
    try std.testing.expect(saw_real and saw_hidden);
}

test "walkData samples dot-prefixed cache files that relOk allows" {
    const gpa = std.testing.allocator;
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-walk-dot");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, "/unused", cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Leading-dot user names pass `relOk` and must remain visible to disk culling.
    try std.testing.expect(proto.relOk(".hidden.bin"));
    try std.testing.expect(proto.relOk("dir/.cache.bin"));
    const entries = [_][]const u8{ "plain.bin", ".hidden.bin", "dir/.cache.bin" };
    var zbuf: [c.PATH_MAX]u8 = undefined;
    for (entries) |e| {
        var fb: [320]u8 = undefined;
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, e });
        try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(fp), 0o700));
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
    }

    var rb: [c.PATH_MAX]u8 = undefined;
    const root = try sys.joinZ(&rb, cache_d, "data");
    var victims: [Store.walk_sample_cap]Store.DiskVictim = undefined;
    var count: usize = 0;
    st.walkData(std.mem.span(root), "", &victims, &count, 0);

    try std.testing.expectEqual(@as(usize, 3), count);
    var saw_plain = false;
    var saw_dotfile = false;
    var saw_dotdir = false;
    for (victims[0..count]) |v| {
        const got = v.rel[0..v.len];
        if (std.mem.eql(u8, got, "plain.bin")) saw_plain = true;
        if (std.mem.eql(u8, got, ".hidden.bin")) saw_dotfile = true;
        if (std.mem.eql(u8, got, "dir/.cache.bin")) saw_dotdir = true;
    }
    try std.testing.expect(saw_plain and saw_dotfile and saw_dotdir);
}

test "get survives concurrent artifact invalidation between loadBits and insert" {
    // Stress `purge_epoch` retries during unlocked `get()` builds; testing allocator
    // catches any double-free/leak across repeated deinit+rebuild cycles.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-epoch");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-epoch");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // forget bumps the path's purge epoch shard exactly once per purge.
    {
        const f = try st.get("epoch.bin", 64, sys.monoSec(std.testing.io));
        st.releaseFile(f);
        const e0 = st.purgeEpochLocked("epoch.bin");
        st.forget("epoch.bin");
        try std.testing.expectEqual(e0 + 1, st.purgeEpochLocked("epoch.bin"));
    }

    var done = std.atomic.Value(bool).init(false);
    const bumper = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, stop: *std.atomic.Value(bool)) void {
            // Bursts with gaps so some builds hit mismatches while others complete without livelock.
            while (!stop.load(.acquire)) {
                s.mu.lockUncancelable(s.io);
                for (&s.purge_epochs) |*e| e.* +%= 1;
                s.mu.unlock(s.io);
                sys.sleepMs(std.testing.io, 1);
            }
        }
    }.run, .{ &st, &done });
    defer {
        done.store(true, .release);
        bumper.join();
    }

    // Each round forces a fresh slow-path build via `forget` while bumper invalidates mid-flight.
    var i: usize = 0;
    while (i < 200) : (i += 1) {
        const f = try st.get("race.bin", 64, sys.monoSec(std.testing.io));
        try std.testing.expectEqual(@as(u64, 64), f.size);
        try std.testing.expectEqual(@as(u32, 64 / 16), f.bits.nbits);
        st.releaseFile(f);
        st.forget("race.bin");
    }
    try std.testing.expectEqual(@as(usize, 0), st.files.count());
}

/// Forces sidecar rewrites to fail via a read-only sidecar file until undone.
const SidecarBroken = struct {
    path_z: [c.PATH_MAX]u8,

    fn apply(st: *Store, rel: []const u8) !SidecarBroken {
        var self = SidecarBroken{ .path_z = undefined };
        _ = try st.cacheMetaPath(&self.path_z, rel);
        try std.testing.expectEqual(@as(i32, 0), c.chmod(&self.path_z, 0o444));
        return self;
    }

    fn undo(self: *const SidecarBroken) void {
        _ = c.chmod(&self.path_z, 0o644);
    }
};

test "punchPiece refuses to cut the hole unless the cleared bits persist" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pp-save");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pp-save");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 37 + 5);
    const f = try st.get("p.bin", pattern.len, 40_000);
    defer st.releaseFile(f);
    // Silence expected `SidecarBroken` warnings for this test scope.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    try std.testing.expect(st.openCache(f) >= 0);
    try std.testing.expectEqual(@as(isize, 32), sys.pwriteAll(f.cache_fd, &pattern, 0));
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(0);
    f.bits.set(1);
    try std.testing.expect(st.saveBits(f, true));
    f.mu.unlock(std.testing.io);

    // Write-ahead rule: if sidecar save fails, refuse punch and keep bytes + mark intact
    // (virtual clock places punch 1 hour past creation).
    var broken = try SidecarBroken.apply(&st, "p.bin");
    defer broken.undo();
    try std.testing.expect(!st.punchPiece(f, 0, 40_000 + 3600));

    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f.bits.get(0));
    f.mu.unlock(std.testing.io);
    var back: [32]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 32), sys.preadAll(f.cache_fd, &back, 0));
    try std.testing.expectEqualSlices(u8, &pattern, &back);

    // Once saves work, the piece culls normally (using same virtual clock base as `40_000`).
    broken.undo();
    try std.testing.expect(st.punchPiece(f, 0, 40_000 + 7200));
    try std.testing.expect(!st.hasPiece(f, 0, 40_000 + 7200));
}

test "disk cull refuses to cut the hole unless the cleared bits persist" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pd-save");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pd-save");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Orphaned artifacts (no live entry): data present, sidecar marks piece 0 filled.
    const pattern = "0123456789abcdef";
    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "d.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    try writeFilledSidecar(&st, "d.bin", pattern.len, &.{0});

    var broken = try SidecarBroken.apply(&st, "d.bin");
    defer broken.undo();
    // Same expected-warning suppression as the punchPiece save test above.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    try std.testing.expect(!st.punchDisk("d.bin"));

    var rb: [16]u8 = undefined;
    const got = sys.readFileBuf(&rb, dp) catch return error.ReadFailed;
    try std.testing.expectEqualStrings(pattern, got);

    // With persistence possible again the orphan punches through cullOne.
    broken.undo();
    try std.testing.expect(st.cullOne(sys.monoSec(std.testing.io)));
    const after = sys.readFileBuf(&rb, dp) catch return error.ReadFailed;
    try std.testing.expectEqualSlices(u8, &@as([pattern.len]u8, @splat(0)), after);
}

test "beginFill surfaces allocation failure instead of spinning" {
    const gpa = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(gpa, .{});
    var st = Store.init(failing.allocator(), std.testing.io, "/unused", "/unused", 16);
    defer st.deinit();
    const f = try st.get("oom.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);

    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, st.beginFill(f, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqual(@as(u32, 0), f.filling.count());

    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(?u64, f.writes), f.filling.get(0));
}

test "rangeBits snapshots a span under one lock, past-nbits bits clear" {
    const gpa = std.testing.allocator;
    var st = Store.init(gpa, std.testing.io, "/unused", "/unused", 16);
    defer st.deinit();
    const f = try st.get("rangebits.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(1);
    f.bits.set(3);
    f.mu.unlock(std.testing.io);

    var out = [_]bool{ true, true, true, true, true, true };
    st.rangeBits(f, 0, 4, out[0..4]);
    try std.testing.expectEqualSlices(bool, &.{ false, true, false, true }, out[0..4]);
    // Past `nbits` (4 pieces at 64 B / 16 B): reads clear, never stale `true`.
    st.rangeBits(f, 2, 6, out[0..4]);
    try std.testing.expectEqualSlices(bool, &.{ false, true, false, false }, out[0..4]);
}

test "originPwriteStat fstats the fd it wrote" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pwstat");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pwstat");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    var pb: [c.PATH_MAX]u8 = undefined;
    const origin_z = try st.originPath(&pb, "pwstat.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, "0123456789abcdef"));

    var ost: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(isize, 4), st.originPwriteStat("pwstat.bin", "wxyz", 12, &ost));
    try std.testing.expectEqual(@as(@TypeOf(ost.st_mode), c.S_IFREG), ost.st_mode & c.S_IFMT);
    try std.testing.expectEqual(@as(i64, 16), ost.st_size);
    const oid = OriginId.fromStat(ost);
    try std.testing.expect(oid.known);
    var sb: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(origin_z, &sb));
    try std.testing.expectEqual(oid.ino, OriginId.fromStat(sb).ino);
    // Missing file: negative errno, `stat_out` untouched semantics untested.
    try std.testing.expectEqual(@as(isize, -c.ENOENT), st.originPwriteStat("gone.bin", "x", 0, &ost));
}

test "beginFill answers filled and raced without claiming or marking" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-claim");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-claim");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Already-filled piece: second `beginFill` returns `.filled` with no claim.
    const f = try st.get("claim.bin", 48, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(0);
    f.mu.unlock(std.testing.io);
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .filled);
    f.mu.lockUncancelable(std.testing.io);
    const no_dangling_claim = !f.filling.contains(0);
    f.mu.unlock(std.testing.io);
    try std.testing.expect(no_dangling_claim);

    // Piece past EOF (raced truncate): `beginFill` returns `.raced` and drops claim unmarked.
    try std.testing.expect((try st.beginFill(f, 5, sys.monoSec(std.testing.io))) == .raced);
    f.mu.lockUncancelable(std.testing.io);
    const dropped_unmarked = !f.bits.get(5) and f.filling.count() == 0;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(dropped_unmarked);

    // Piece becomes fillable again once size + bitfield grow together under `file.mu`.
    f.mu.lockUncancelable(std.testing.io);
    f.bits.deinit(gpa);
    f.bits = try piece.Bitfield.init(gpa, piece.count(112, st.piece_size));
    f.size = 112;
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 5, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 5, "0123456789abcdef", null, sys.monoSec(std.testing.io)));
    try std.testing.expect(st.hasPiece(f, 5, sys.monoSec(std.testing.io)));

    // Dead entry (`forget`): `beginFill` returns `.raced`.
    st.forget("claim.bin");
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .raced);
}

test "sidecar save and cache open recreate a deleted parent directory" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-mkdir");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-mkdir");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Lazy `mkdirAll` on ENOENT in `saveBits` and `openCache` must create missing parent dirs.
    const f = try st.get("deep/sub/x.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) >= 0);

    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "deep/sub/x.bin");
    var db2: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db2, "deep/sub/x.bin");
    var stbuf: c.struct_stat = undefined;

    // Remove both artifact subtrees; the next save and open must rebuild them.
    {
        var pb: [c.PATH_MAX]u8 = undefined;
        const meta_parent = try std.mem.print(&pb, "{s}/meta/deep", .{cache_d});
        sys.deleteTree(std.testing.io, meta_parent);
        var qb: [c.PATH_MAX]u8 = undefined;
        const data_parent = try std.mem.print(&qb, "{s}/data/deep", .{cache_d});
        sys.deleteTree(std.testing.io, data_parent);
    }

    try std.testing.expect(st.saveBits(f, false));
    try std.testing.expect(sys.statPath(mp, &stbuf) == 0);
    // Close live fd (like `reapIdle`) so reopen exercises the disk open path.
    f.mu.lockUncancelable(std.testing.io);
    sys.close(f.cache_fd);
    f.cache_fd = -1;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(st.openCache(f) >= 0);
    try std.testing.expect(sys.statPath(dp, &stbuf) == 0);
}

test "openCache refuses a symlink planted at the data path" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-sym");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-sym");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // `O_NOFOLLOW` on cache data: planted symlink must fail open and leave target untouched.
    var tb: [192]u8 = undefined;
    const target = try std.mem.print(&tb, "{s}/outside.txt", .{origin_d});
    var zb: [192]u8 = undefined;
    const target_z = try sys.toZ(&zb, target);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(target_z, "keepme"));

    var db: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "sym.bin");
    try std.testing.expectEqual(@as(i32, 0), c.symlink(target_z, dp));

    const f = try st.get("sym.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) < 0);

    var rb: [8]u8 = undefined;
    try std.testing.expectEqualStrings("keepme", try sys.readFileBuf(&rb, try sys.toZ(&zb, target)));
}

test "ensureLayout preserves mkdirAll errors for non-directory paths" {
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-layout-error");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(std.testing.allocator, std.testing.io, cache_d, cache_d, 16);
    defer st.deinit();

    var buf: [c.PATH_MAX]u8 = undefined;
    for ([_][]const u8{ "data", "meta", "pin" }) |sub| {
        const path = try st.cacheSubPath(&buf, sub, "");
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, ""));
        try std.testing.expectEqual(@as(i32, -c.ENOTDIR), st.ensureLayout());
        try std.testing.expectEqual(@as(i32, 0), sys.unlink(path));
    }
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
}

test "tightenCacheDir and setPin surface mkdir/open errnos instead of swallowing them" {
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-tighten-error");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(std.testing.allocator, std.testing.io, cache_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Missing path: open fails ENOENT and the errno reaches the caller (the old
    // `void` helper returned silently and `ensureLayout` reported success).
    var zb: [c.PATH_MAX]u8 = undefined;
    const missing = try sys.joinZ(&zb, cache_d, "no-such-dir");
    try std.testing.expectEqual(@as(i32, -c.ENOENT), Store.tightenCacheDir(missing));

    // Regular file where the pin parent must be created: setPin reports the
    // mkdir errno rather than masking it behind a retry-open ENOENT.
    var fb: [c.PATH_MAX]u8 = undefined;
    const blocker = try st.cacheSubPath(&fb, "pin", "blocker");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(blocker, ""));
    try std.testing.expectEqual(@as(i32, -c.ENOTDIR), st.setPin("blocker/x.bin", true));
}

test "openCache creates owner-only data files and tightens leftovers" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-mode");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-mode");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var db: [c.PATH_MAX]u8 = undefined;
    const data_dir = try st.cacheSubPath(&db, "data", "");
    var dst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(data_dir, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);

    // Cache root (holding `status.json`, `update.req`/`update.ack`) is tightened from 0755 to 0700.
    {
        var rb: [c.PATH_MAX]u8 = undefined;
        const rootp = sys.joinZ(&rb, cache_d, "") catch return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(i32, 0), c.chmod(rootp, 0o755));
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        try std.testing.expectEqual(@as(i32, 0), sys.statPath(rootp, &dst));
        try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);
    }

    // Leftover 0755 `data/`/`meta/`/`pin/` dirs are tightened to 0700 by `ensureLayout`.
    for ([_][]const u8{ "data", "meta", "pin" }) |sub| {
        const dir = try st.cacheSubPath(&db, sub, "");
        try std.testing.expectEqual(@as(i32, 0), c.chmod(dir, 0o755));
    }
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    for ([_][]const u8{ "data", "meta", "pin" }) |sub| {
        const dir = try st.cacheSubPath(&db, sub, "");
        try std.testing.expectEqual(@as(i32, 0), sys.statPath(dir, &dst));
        try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);
    }

    const f = try st.get("weights.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) >= 0);

    var dp: [c.PATH_MAX]u8 = undefined;
    const path = try st.cacheDataPath(&dp, "weights.bin");
    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(path, &stbuf));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), stbuf.st_mode & 0o777);

    // Leftover 0644 data file is tightened to 0600 on reopen (`O_CREAT` ignores mode on existing).
    f.mu.lockUncancelable(std.testing.io);
    sys.close(f.cache_fd);
    f.cache_fd = -1;
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(i32, 0), c.chmod(path, 0o644));
    try std.testing.expect(st.openCache(f) >= 0);
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(path, &stbuf));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), stbuf.st_mode & 0o777);

    // Nested parents under `data/`/`meta/`/`pin/` must also be 0700 (not 0755).
    const nested = try st.get("gguf/w.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(nested);
    try std.testing.expect(st.openCache(nested) >= 0);
    const data_sub = try st.cacheSubPath(&db, "data", "gguf");
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(data_sub, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);
    try std.testing.expectEqual(@as(i32, 0), st.setPin("gguf/w.bin", true));
    const pin_sub = try st.cacheSubPath(&db, "pin", "gguf");
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(pin_sub, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);
    const pin_fp = try st.cachePinPath(&db, "gguf/w.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(pin_fp, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), dst.st_mode & 0o777);
    // Leftover 0644 pin marker is tightened to 0600 on next pin.
    try std.testing.expectEqual(@as(i32, 0), c.chmod(pin_fp, 0o644));
    try std.testing.expectEqual(@as(i32, 0), st.setPin("gguf/w.bin", true));
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(pin_fp, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), dst.st_mode & 0o777);
    try std.testing.expect(st.copyIntoCache(nested, 0, &@as([32]u8, @splat(0))));
    const meta_sub = try st.cacheSubPath(&db, "meta", "gguf");
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(meta_sub, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);
    const meta_fp = try st.cacheMetaPath(&db, "gguf/w.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(meta_fp, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), dst.st_mode & 0o777);
    try std.testing.expectEqual(@as(i32, 0), c.chmod(meta_fp, 0o644));
    nested.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(st.saveBits(nested, false));
    nested.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(meta_fp, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), dst.st_mode & 0o777);
}

test "loadBits refuses a symlink planted at the sidecar path" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-metasym");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-metasym");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Planted symlink to a filled sidecar (basename target): `O_NOFOLLOW` must refuse and start empty.
    var bits = try piece.Bitfield.init(gpa, piece.count(16, 16));
    defer bits.deinit(gpa);
    bits.set(0);
    var blob_buf: [64]u8 = undefined;
    const blob = try bits.encodeTo(16, 16, &blob_buf);
    var tb: [c.PATH_MAX]u8 = undefined;
    const target = try st.cacheMetaPath(&tb, "outside.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(target, blob));

    var mb: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "sym.bin");
    try std.testing.expectEqual(@as(i32, 0), c.symlink("outside.bin.pieces", mp));

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const f = try st.get("sym.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(!f.bits.get(0));
}

test "origin access refuses an intermediate symlink component" {
    // `O_NOFOLLOW` covers only the final component; a planted intermediate
    // dir symlink must not redirect pread/pwrite/stat outside the origin.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-intlink");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-intlink");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var xb: [192]u8 = undefined;
    const outside_d = try sys.scratchDir(&xb, "modelfs-o-outside");
    defer sys.deleteTree(std.testing.io, outside_d);
    var pb: [256]u8 = undefined;
    var zb2: [256]u8 = undefined;
    const secret_z = try sys.toZ(&zb2, try std.mem.print(&pb, "{s}/secret.bin", .{outside_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(secret_z, "s3cret"));

    var eb: [c.PATH_MAX]u8 = undefined;
    const evil = try st.originPath(&eb, "sub");
    var ob2: [256]u8 = undefined;
    const outside_z = try sys.toZ(&ob2, outside_d);
    try std.testing.expectEqual(@as(i32, 0), c.symlink(outside_z, evil));

    var st2: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.statOrigin("sub/secret.bin", &st2));
    var rbuf: [8]u8 = undefined;
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.originPread("sub/secret.bin", &rbuf, 0));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.originPwrite("sub/secret.bin", &rbuf, 0));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.originFsync("sub/secret.bin", false));
    try std.testing.expectEqualStrings("s3cret", try sys.readFileBuf(&rbuf, secret_z));
    // Mutations must refuse the same planted link: unlink/rmdir would delete
    // outside the origin, rename/mkdir would create or move there.
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.unlinkOrigin("sub/secret.bin"));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.mkdirOrigin("sub/newdir", 0o755));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.rmdirOrigin("sub/nested"));
    try std.testing.expectEqual(@as(i32, -c.ENOTDIR), st.rmdirOrigin("sub"));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.renameOrigin("sub/secret.bin", "moved.bin", 0));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.renameOrigin("moved.bin", "sub/moved.bin", 0));
    try std.testing.expectEqualStrings("s3cret", try sys.readFileBuf(&rbuf, secret_z));

    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(try st.originPath(&eb, "real")), 0o755));
    var fb: [256]u8 = undefined;
    var zb3: [256]u8 = undefined;
    const real_z = try sys.toZ(&zb3, try std.mem.print(&fb, "{s}/real/file.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(real_z, "model"));
    try std.testing.expectEqual(@as(isize, 5), st.originPread("real/file.bin", rbuf[0..5], 0));
    try std.testing.expectEqualStrings("model", rbuf[0..5]);
}

test "origin mutators refuse an intermediate symlink component" {
    // By-path mutators (unlink/rename/mkdir/rmdir/statfs) must not follow a
    // planted intermediate dir symlink outside the origin; ENOENT parents
    // still fall through so FUSE-retry convergence and new-dir mkdirs work.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-intmut");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-intmut");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var xb: [192]u8 = undefined;
    const outside_d = try sys.scratchDir(&xb, "modelfs-o-intmut-out");
    defer sys.deleteTree(std.testing.io, outside_d);
    var pb: [256]u8 = undefined;
    var zb2: [256]u8 = undefined;
    const victim_z = try sys.toZ(&zb2, try std.mem.print(&pb, "{s}/victim.bin", .{outside_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(victim_z, "keepme"));

    var eb: [c.PATH_MAX]u8 = undefined;
    const evil = try st.originPath(&eb, "sub");
    var ob2: [256]u8 = undefined;
    const outside_z = try sys.toZ(&ob2, outside_d);
    try std.testing.expectEqual(@as(i32, 0), c.symlink(outside_z, evil));

    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.unlinkOrigin("sub/victim.bin"));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.renameOrigin("sub/victim.bin", "moved.bin", 0));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.renameOrigin("top.bin", "sub/moved.bin", 0));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.mkdirOrigin("sub/newdir", 0o755));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.rmdirOrigin("sub/victim.bin"));
    var vs: c.struct_statfs = undefined;
    try std.testing.expectEqual(@as(i32, -c.ELOOP), st.originStatfs("sub/victim.bin", &vs));

    // Victim untouched outside the origin.
    var rbuf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("keepme", try sys.readFileBuf(&rbuf, victim_z));
    var ost: c.struct_stat = undefined;
    try std.testing.expect(sys.lstatPath(victim_z, &ost) == 0);

    // Missing parents fall through: mkdir of a new top-level dir and
    // ENOENT-convergent unlink/rmdir still succeed.
    try std.testing.expectEqual(@as(i32, 0), st.mkdirOrigin("fresh", 0o755));
    try std.testing.expectEqual(@as(i32, 0), st.unlinkOrigin("fresh/missing.bin"));
    try std.testing.expectEqual(@as(i32, 0), st.rmdirOrigin("fresh/missing-dir"));
}

test "origin access refuses a symlink planted at the model path" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-origsym");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-origsym");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Origin `O_NOFOLLOW`: planted symlink surfaces as `S_IFLNK` on `statOrigin` and fails
    // ELOOP on pread/pwrite/fsync/statfs without touching the target.
    var tb: [192]u8 = undefined;
    const target = try std.mem.print(&tb, "{s}/secret.txt", .{origin_d});
    var zb: [192]u8 = undefined;
    const target_z = try sys.toZ(&zb, target);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(target_z, "s3cret"));

    var lb: [c.PATH_MAX]u8 = undefined;
    const lp = try st.originPath(&lb, "planted.gguf");
    try std.testing.expectEqual(@as(i32, 0), c.symlink(target_z, lp));

    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), st.statOrigin("planted.gguf", &stbuf));
    try std.testing.expect((stbuf.st_mode & c.S_IFMT) == c.S_IFLNK);

    var rbuf: [8]u8 = undefined;
    try std.testing.expectEqual(-c.ELOOP, st.originPread("planted.gguf", &rbuf, 0));
    try std.testing.expectEqual(-c.ELOOP, st.originPwrite("planted.gguf", &rbuf, 0));
    try std.testing.expectEqual(-c.ELOOP, st.originFsync("planted.gguf", false));
    try std.testing.expectEqual(-c.ELOOP, st.originFsync("planted.gguf", true));
    var vs: c.struct_statfs = undefined;
    try std.testing.expectEqual(-c.ELOOP, st.originStatfs("planted.gguf", &vs));
    // The planted target keeps its bytes: nothing read or wrote through.
    try std.testing.expectEqualStrings("s3cret", try sys.readFileBuf(&rbuf, target_z));

    // A regular origin file keeps working through the same calls.
    var fz: [192]u8 = undefined;
    const real_z = try sys.toZ(&fz, try std.mem.print(&tb, "{s}/real.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(real_z, "model"));
    try std.testing.expectEqual(@as(isize, 5), st.originPread("real.bin", rbuf[0..5], 0));
    try std.testing.expectEqualStrings("model", rbuf[0..5]);
    try std.testing.expectEqual(@as(i32, 0), st.originStatfs("real.bin", &vs));
    try std.testing.expect(vs.f_blocks > 0);
}

test "origin access refuses a FIFO planted at the model path" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-origfifo");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-origfifo");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Origin `O_NONBLOCK`: FIFO fails immediately (ESPIPE on pread, ENXIO on writer-less pwrite) without hanging.
    var lb: [c.PATH_MAX]u8 = undefined;
    const lp = try st.originPath(&lb, "fifo.gguf");
    try std.testing.expectEqual(@as(c_int, 0), c.mkfifo(lp, 0o600));

    var rbuf: [8]u8 = undefined;
    try std.testing.expectEqual(-c.ESPIPE, st.originPread("fifo.gguf", &rbuf, 0));
    try std.testing.expectEqual(-c.ENXIO, st.originPwrite("fifo.gguf", rbuf[0..5], 0));
    // `O_RDONLY|O_NONBLOCK` FIFO fsync fails EINVAL without hanging.
    try std.testing.expectEqual(-c.EINVAL, st.originFsync("fifo.gguf", false));
}

test "originFsync of a regular file succeeds and missing is ENOENT" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-fsync");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-fsync");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    try std.testing.expectEqual(-c.ENOENT, st.originFsync("gone.bin", false));

    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const real_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/real.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(real_z, "model"));
    try std.testing.expectEqual(@as(i32, 0), st.originFsync("real.bin", false));
    try std.testing.expectEqual(@as(i32, 0), st.originFsync("real.bin", true));
}

test "late finisher on a forgotten entry does not resurrect the sidecar" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-latefin");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-latefin");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var mb: [c.PATH_MAX]u8 = undefined;
    var stbuf: c.struct_stat = undefined;

    // Fill claimed before `forget`: late `finishPiece` must drop claim without recreating a sidecar.
    const f = try st.get("late.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    st.forget("late.bin");
    _ = st.finishPiece(f, 0, true, piece.len(f.size, 0, st.piece_size), null, sys.monoSec(std.testing.io));
    const mp = try st.cacheMetaPath(&mb, "late.bin");
    try std.testing.expect(sys.statPath(mp, &stbuf) != 0);
    st.releaseFile(f);

    // `copyIntoCache` on a dead entry must fail without marking or saving.
    const f2 = try st.get("late2.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    try std.testing.expect(st.openCache(f2) >= 0);
    st.forget("late2.bin");
    const mp2 = try st.cacheMetaPath(&mb, "late2.bin");
    try std.testing.expect(!st.copyIntoCache(f2, 0, "0123456789abcdef"));
    try std.testing.expect(sys.statPath(mp2, &stbuf) != 0);

    // `dead` stamp under `file.mu` serializes against `finishPiece` so no save slips through.
    const f3 = try st.get("late3.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f3);
    st.forget("late3.bin");
    f3.mu.lockUncancelable(std.testing.io);
    const dead_seen = f3.dead.load(.acquire);
    f3.mu.unlock(std.testing.io);
    try std.testing.expect(dead_seen);
}

test "forget racing the last releaseFile cannot double-free" {
    // Concurrency stress: `forget` racing `releaseFile` must never double-free (checked by testing allocator).
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-forgfree");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-forgfree");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var done = std.atomic.Value(bool).init(false);
    const forgetter = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, stop: *std.atomic.Value(bool)) void {
            var i: usize = 0;
            while (!stop.load(.acquire)) : (i += 1) {
                s.forget("race.bin");
                // Bounded iteration cap so a wedged thread cannot hang the suite.
                if (i > 100_000) break;
            }
        }
    }.run, .{ &st, &done });
    var joined = false;
    defer if (!joined) forgetter.join();

    var i: usize = 0;
    while (i < 100_000) : (i += 1) {
        const f = try st.get("race.bin", 64, sys.monoSec(std.testing.io));
        st.releaseFile(f);
    }
    done.store(true, .release);
    forgetter.join();
    joined = true;
    // Store remains usable after the race ends.
    const f = try st.get("race.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u64, 64), f.size);
}

test "completeFill records the trusted digest; expectedHash and clearHashes obey" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hash");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hash");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("h.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    // No manifest or local fill -> `expectedHash` returns null (forces origin fill).
    try std.testing.expect(st.expectedHash(f, 0, 0) == null);
    var h: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h, sys.monoSec(std.testing.io)));
    const got = st.expectedHash(f, 0, 0).?;
    try std.testing.expectEqualSlices(u8, &h, &got);
    // A different piece stays unknown.
    try std.testing.expect(st.expectedHash(f, 1, 0) == null);
    // The admit also armed the manifest publish flag.
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f.manifest_dirty);
    f.mu.unlock(std.testing.io);
    // clearHashes drops the expectation and re-arms the publish flag.
    f.mu.lockUncancelable(std.testing.io);
    st.clearHashes(f);
    f.mu.unlock(std.testing.io);
    try std.testing.expect(st.expectedHash(f, 0, 0) == null);
}

test "copyIntoCache records fully covered piece digests and drops boundary ones" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-whash");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-whash");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("w.bin", 48, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    // A full 16-byte write of piece 1 (offset 16): its digest is recorded.
    const piece1 = "ABCDEFGHIJKLMNOP";
    try std.testing.expect(st.copyIntoCache(f, 16, piece1));
    var h1: [piece.digest_len]u8 = undefined;
    piece.digest(piece1, &h1);
    try std.testing.expectEqualSlices(u8, &h1, &st.expectedHash(f, 1, 0).?);
    // Piece 0 was never written: no hash.
    try std.testing.expect(st.expectedHash(f, 0, 0) == null);

    // 20-byte write at 0 covers piece 0 (records digest) and partially overlaps piece 1 (drops old digest).
    const w20 = "0123456789abcdefXXXX";
    try std.testing.expect(st.copyIntoCache(f, 0, w20));
    var h0: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h0);
    try std.testing.expectEqualSlices(u8, &h0, &st.expectedHash(f, 0, 0).?);
    try std.testing.expect(st.expectedHash(f, 1, 0) == null);
}

test "copyIntoCache only drops partially overwritten boundary hashes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-boundary");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-boundary");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    const initial: [256]u8 = @splat('a');
    const patch: [256]u8 = @splat('b');
    const f = try st.get("boundary.bin", initial.len, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    const ranges = [_]struct { off: usize, len: usize }{
        .{ .off = 0, .len = 192 },
        .{ .off = 8, .len = 192 },
        .{ .off = 16, .len = 192 },
        .{ .off = 15, .len = 2 },
        .{ .off = 17, .len = 3 },
        .{ .off = 16, .len = 0 },
        .{ .off = 248, .len = 8 },
    };
    for (ranges) |range| {
        try std.testing.expect(st.copyIntoCache(f, 0, &initial));
        const generation = f.writes;
        try std.testing.expect(st.copyIntoCache(f, range.off, patch[0..range.len]));
        try std.testing.expectEqual(generation + 1, f.writes);
        var expected = initial;
        @memcpy(expected[range.off..][0..range.len], patch[0..range.len]);
        var actual: [initial.len]u8 = undefined;
        try std.testing.expectEqual(@as(isize, actual.len), st.readCache(f, &actual, 0, sys.monoSec(std.testing.io)));
        try std.testing.expectEqualSlices(u8, &expected, &actual);
        for (0..initial.len / 16) |i| {
            const start = i * 16;
            const end = start + 16;
            const overlaps = range.len != 0 and start < range.off + range.len and end > range.off;
            const covered = start >= range.off and end <= range.off + range.len;
            if (overlaps and !covered) {
                try std.testing.expect(st.expectedHash(f, @intCast(i), 0) == null);
            } else {
                var h: [piece.digest_len]u8 = undefined;
                piece.digest(expected[start..end], &h);
                try std.testing.expectEqualSlices(u8, &h, &st.expectedHash(f, @intCast(i), 0).?);
            }
            try std.testing.expect(st.hasPiece(f, @intCast(i), sys.monoSec(std.testing.io)));
        }
    }
}

test "copyIntoCache preserves matching prefixes and updates changed or missing hashes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wprefix");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wprefix");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    const f = try st.get("prefix.bin", 80, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    const initial: [80]u8 = @splat('a');
    try std.testing.expect(st.copyIntoCache(f, 0, &initial));
    for ([_]bool{ false, true }) |missing| {
        for (0..3) |first_changed| {
            try std.testing.expect(st.copyIntoCache(f, 0, &initial));
            var patch: [48]u8 = @splat('a');
            if (missing) {
                try std.testing.expect(f.hashes.remove(@intCast(first_changed + 1)));
            } else {
                @memset(patch[first_changed * 16 ..], 'b');
            }
            const generation = f.writes;
            try std.testing.expect(st.copyIntoCache(f, 16, &patch));
            try std.testing.expectEqual(generation + 1, f.writes);
            try std.testing.expect(st.copyIntoCache(f, 16, &patch));
            try std.testing.expectEqual(generation + 1, f.writes);
            var actual: [80]u8 = undefined;
            try std.testing.expectEqual(@as(isize, actual.len), st.readCache(f, &actual, 0, sys.monoSec(std.testing.io)));
            try std.testing.expectEqualSlices(u8, initial[0..16], actual[0..16]);
            try std.testing.expectEqualSlices(u8, &patch, actual[16..64]);
            try std.testing.expectEqualSlices(u8, initial[64..], actual[64..]);
            for (0..5) |i| {
                var h: [piece.digest_len]u8 = undefined;
                piece.digest(actual[i * 16 ..][0..16], &h);
                try std.testing.expectEqualSlices(u8, &h, &st.expectedHash(f, @intCast(i), 0).?);
                try std.testing.expect(st.hasPiece(f, @intCast(i), sys.monoSec(std.testing.io)));
            }
        }
    }
}

test "copyIntoCache does not treat matching middle pieces as a partial-write retry" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wpartial");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wpartial");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const initial: [48]u8 = @splat('a');
    const patch = "BBBBBBBB" ++ "aaaaaaaaaaaaaaaa" ++ "CCCCCCCC";
    for ([_]bool{ false, true }) |busy| {
        const f = try st.get(if (busy) "busy.bin" else "idle.bin", initial.len, sys.monoSec(std.testing.io));
        defer st.releaseFile(f);
        try std.testing.expect(st.copyIntoCache(f, 0, &initial));
        if (busy) f.xfer.store(1, .monotonic);
        defer f.xfer.store(0, .monotonic);
        try std.testing.expectEqual(!busy, st.copyIntoCache(f, 8, patch));
        try std.testing.expectEqual(@as(u64, 2), f.writes);
        try std.testing.expect(st.expectedHash(f, 0, 0) == null);
        try std.testing.expect(st.expectedHash(f, 2, 0) == null);
        for (0..3) |i| try std.testing.expectEqual(!busy, st.hasPiece(f, @intCast(i), sys.monoSec(std.testing.io)));
        if (busy) {
            try std.testing.expect(st.expectedHash(f, 1, 0) == null);
        } else {
            var h: [piece.digest_len]u8 = undefined;
            piece.digest(patch[8..24], &h);
            try std.testing.expectEqualSlices(u8, &h, &st.expectedHash(f, 1, 0).?);
            var actual: [48]u8 = undefined;
            try std.testing.expectEqual(@as(isize, actual.len), st.readCache(f, &actual, 0, sys.monoSec(std.testing.io)));
            try std.testing.expectEqualStrings("aaaaaaaa" ++ patch ++ "aaaaaaaa", &actual);
        }
    }
}

test "manifest publish then load: a fresh store verifies peer expectations from origin" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-manifest");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-manifest");
    defer sys.deleteTree(std.testing.io, cache_d);

    var writer = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer writer.deinit();
    try std.testing.expectEqual(@as(i32, 0), writer.ensureLayout());
    const wf = try writer.get("m.bin", 32, sys.monoSec(std.testing.io));
    defer writer.releaseFile(wf);
    var h0: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h0);
    var h1: [piece.digest_len]u8 = undefined;
    piece.digest("ABCDEFGHIJKLMNOP", &h1);
    try std.testing.expectEqual(@as(u32, 16), (try writer.beginFill(wf, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), writer.completeFill(wf, 0, "0123456789abcdef", h0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqual(@as(u32, 16), (try writer.beginFill(wf, 1, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), writer.completeFill(wf, 1, "ABCDEFGHIJKLMNOP", h1, sys.monoSec(std.testing.io)));
    writer.publishManifest(wf);

    // Cold reader store loads the published origin manifest and gets trusted hashes.
    var reader = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer reader.deinit();
    try std.testing.expectEqual(@as(i32, 0), reader.ensureLayout());
    const rf = try reader.get("m.bin", 32, sys.monoSec(std.testing.io));
    defer reader.releaseFile(rf);
    const got0 = reader.expectedHash(rf, 0, 0).?;
    const got1 = reader.expectedHash(rf, 1, 0).?;
    try std.testing.expectEqualSlices(u8, &h0, &got0);
    try std.testing.expectEqualSlices(u8, &h1, &got1);
    try std.testing.expect(reader.expectedHash(rf, 2, 0) == null);

    // Manifest with mismatched `piece_size` or `file_size` is ignored.
    var other = Store.init(gpa, std.testing.io, origin_d, cache_d, 32);
    defer other.deinit();
    const of = try other.get("m.bin", 32, sys.monoSec(std.testing.io));
    defer other.releaseFile(of);
    try std.testing.expect(other.expectedHash(of, 0, 0) == null);
}

test "reconcile drops every trusted hash with the old marks" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rsize-hash");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rsize-hash");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("r.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    var h: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h, sys.monoSec(std.testing.io)));
    try std.testing.expect(st.expectedHash(f, 0, 0) != null);
    // Size change reconciles: resets both bits and digests.
    const f2 = try st.get("r.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    try std.testing.expectEqual(f, f2);
    try std.testing.expect(st.expectedHash(f2, 0, 0) == null);
    f2.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u32, 0), f2.bits.filled());
    f2.mu.unlock(std.testing.io);
}

test "a transient manifest absence is retried and picked up after publication" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-manifest-retry");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-manifest-retry");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Missing manifest must retry after `manifest_retry_ms` (NFS negative cache / close
    // lag), driven deterministically via virtual `now_ms`.
    var reader = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer reader.deinit();
    try std.testing.expectEqual(@as(i32, 0), reader.ensureLayout());
    reader.manifest_retry_ms = 5;
    const t0: i64 = 1000;
    const rf = try reader.get("m.bin", 32, sys.monoSec(std.testing.io));
    defer reader.releaseFile(rf);
    try std.testing.expect(reader.expectedHash(rf, 0, t0) == null);

    // The writer publishes its manifest (as its release would).
    var writer = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer writer.deinit();
    try std.testing.expectEqual(@as(i32, 0), writer.ensureLayout());
    const wf = try writer.get("m.bin", 32, sys.monoSec(std.testing.io));
    defer writer.releaseFile(wf);
    var h0: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h0);
    try std.testing.expectEqual(@as(u32, 16), (try writer.beginFill(wf, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), writer.completeFill(wf, 0, "0123456789abcdef", h0, sys.monoSec(std.testing.io)));
    writer.publishManifest(wf);

    // Boundary check (`retry_at = t0 + 5`): exclusive before, inclusive at `t0 + 5`.
    try std.testing.expect(reader.expectedHash(rf, 0, t0) == null);
    try std.testing.expect(reader.expectedHash(rf, 0, t0 + 4) == null);
    const got = reader.expectedHash(rf, 0, t0 + 5).?;
    try std.testing.expectEqualSlices(u8, &h0, &got);
}

test "a manifest load in flight singleflights the other hydrators" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-manifest-sf");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-manifest-sf");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
    const f = try st.get("m.bin", 32, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    const t0: i64 = 1000;

    // With `manifest_loading` held (singleflight), a second caller falls through to null
    // (origin fill) instead of starting a duplicate origin read.
    f.mu.lockUncancelable(std.testing.io);
    f.manifest_loading = true;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(st.expectedHash(f, 0, t0) == null);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f.manifest_loading);
    f.mu.unlock(std.testing.io);

    // Once released, the next load runs and does not stay wedged.
    f.mu.lockUncancelable(std.testing.io);
    f.manifest_loading = false;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(st.expectedHash(f, 0, t0) == null);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(!f.manifest_loading);
    f.mu.unlock(std.testing.io);
}

test "OriginId.contentChanged is newer mtime, newer ctime, or ino" {
    const a = OriginId{ .mtime_sec = 10, .mtime_nsec = 5, .ctime_sec = 10, .ctime_nsec = 5, .ino = 1, .known = true };
    const newer_sec = OriginId{ .mtime_sec = 11, .mtime_nsec = 0, .ctime_sec = 11, .ino = 1, .known = true };
    const newer_nsec = OriginId{ .mtime_sec = 10, .mtime_nsec = 6, .ctime_sec = 10, .ctime_nsec = 6, .ino = 1, .known = true };
    const older = OriginId{ .mtime_sec = 9, .ctime_sec = 9, .ino = 1, .known = true };
    const other_ino = OriginId{ .mtime_sec = 10, .mtime_nsec = 5, .ctime_sec = 10, .ctime_nsec = 5, .ino = 2, .known = true };
    // Same mtime, newer ctime (same-tick or `utimensat`-pinned rewrite).
    const ctime_only = OriginId{ .mtime_sec = 10, .mtime_nsec = 5, .ctime_sec = 10, .ctime_nsec = 6, .ino = 1, .known = true };
    // Older mtime, newer ctime (clock stepped backward): rewrite, not NFS lag.
    const clock_stepped_back = OriginId{ .mtime_sec = 9, .ctime_sec = 11, .ino = 1, .known = true };
    const unknown = OriginId{};
    try std.testing.expect(OriginId.contentChanged(a, newer_sec));
    try std.testing.expect(OriginId.contentChanged(a, newer_nsec));
    try std.testing.expect(OriginId.contentChanged(a, other_ino));
    try std.testing.expect(OriginId.contentChanged(a, ctime_only));
    try std.testing.expect(OriginId.contentChanged(a, clock_stepped_back));
    try std.testing.expect(!OriginId.contentChanged(a, older));
    try std.testing.expect(!OriginId.contentChanged(a, a));
    try std.testing.expect(!OriginId.contentChanged(a, unknown));
    try std.testing.expect(!OriginId.contentChanged(unknown, newer_sec));
    try std.testing.expect(OriginId.eql(a, a));
    try std.testing.expect(!OriginId.eql(a, newer_sec));
    try std.testing.expect(!OriginId.eql(a, older));
    try std.testing.expect(!OriginId.eql(a, other_ino));
    try std.testing.expect(!OriginId.eql(a, ctime_only));
    try std.testing.expect(!OriginId.eql(a, clock_stepped_back));
    try std.testing.expect(!OriginId.eql(a, unknown));
    try std.testing.expect(!OriginId.eql(unknown, unknown));
    // Lag is both stamps older together; mixed stamps never read as lag.
    try std.testing.expect(OriginId.strictlyOlderSameIno(a, older));
    try std.testing.expect(!OriginId.strictlyOlderSameIno(a, clock_stepped_back));
    try std.testing.expect(!OriginId.strictlyOlderSameIno(a, ctime_only));
    try std.testing.expect(!OriginId.strictlyOlderSameIno(a, a));
}

test "OriginId.newerThanMtime is a strictly newer write than the sampled artifact" {
    const id = OriginId{ .mtime_sec = 10, .mtime_nsec = 5, .ctime_sec = 10, .ctime_nsec = 5, .ino = 1, .known = true };
    var older: c.struct_stat = undefined;
    older.st_mtim = .{ .tv_sec = 9, .tv_nsec = 0 };
    older.st_ctim = .{ .tv_sec = 9, .tv_nsec = 0 };
    var same: c.struct_stat = undefined;
    same.st_mtim = .{ .tv_sec = 10, .tv_nsec = 5 };
    same.st_ctim = .{ .tv_sec = 10, .tv_nsec = 5 };
    var newer: c.struct_stat = undefined;
    newer.st_mtim = .{ .tv_sec = 10, .tv_nsec = 6 };
    newer.st_ctim = .{ .tv_sec = 10, .tv_nsec = 6 };
    // Same mtime, older ctime: artifact predates a pinned-mtime rewrite.
    var ctime_older: c.struct_stat = undefined;
    ctime_older.st_mtim = .{ .tv_sec = 10, .tv_nsec = 5 };
    ctime_older.st_ctim = .{ .tv_sec = 10, .tv_nsec = 4 };
    try std.testing.expect(id.newerThanMtime(older));
    try std.testing.expect(!id.newerThanMtime(same));
    try std.testing.expect(!id.newerThanMtime(newer));
    try std.testing.expect(id.newerThanMtime(ctime_older));
    try std.testing.expect(!(OriginId{}).newerThanMtime(older));
}

test "same-size rewrite with newer mtime wipes cache marks and hashes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-id-mtime");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-id-mtime");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    const id2 = OriginId{ .mtime_sec = 200, .mtime_nsec = 0, .ino = 7, .known = true };
    const f = try st.getIdentified("rw.bin", 16, id1, t0);
    var h: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h, t0));
    try std.testing.expect(st.hasPiece(f, 0, t0));
    try std.testing.expect(st.expectedHash(f, 0, 0) != null);

    const f2 = try st.getIdentified("rw.bin", 16, id2, t0);
    defer st.releaseFile(f2);
    try std.testing.expectEqual(f, f2);
    st.releaseFile(f);
    try std.testing.expect(!st.hasPiece(f2, 0, t0));
    try std.testing.expect(st.expectedHash(f2, 0, 0) == null);
}

test "OriginId ctime move detects a preserved-mtime rewrite; v1 falls back" {
    const a = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .ctime_sec = 100, .ctime_nsec = 0, .known = true, .ctime_known = true };
    // Same ino, mtime preserved exactly, ctime advanced: cp -a / rsync -t.
    const preserved = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .ctime_sec = 101, .ctime_nsec = 0, .known = true, .ctime_known = true };
    // Mtime set back, ctime advanced: the restore shape.
    const restored = OriginId{ .mtime_sec = 90, .mtime_nsec = 0, .ino = 7, .ctime_sec = 101, .ctime_nsec = 0, .known = true, .ctime_known = true };
    // Identical stamps: unchanged, and identical is not lag either.
    try std.testing.expect(OriginId.contentChanged(a, preserved));
    try std.testing.expect(OriginId.contentChanged(a, restored));
    try std.testing.expect(!OriginId.strictlyOlderSameIno(a, restored));
    try std.testing.expect(!OriginId.contentChanged(a, a));
    try std.testing.expect(!OriginId.eql(a, preserved));
    try std.testing.expect(OriginId.eql(a, a));
    // Lag with ctime intact: older mtime, same ctime -- still lag.
    const lag = OriginId{ .mtime_sec = 90, .mtime_nsec = 0, .ino = 7, .ctime_sec = 100, .ctime_nsec = 0, .known = true, .ctime_known = true };
    try std.testing.expect(!OriginId.contentChanged(a, lag));
    try std.testing.expect(OriginId.strictlyOlderSameIno(a, lag));
    // Mixed v1/v2 falls back to mtime-only rules (preserves mixed-version fleet compatibility).
    const v1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    try std.testing.expect(!OriginId.contentChanged(v1, preserved));
    try std.testing.expect(!OriginId.contentChanged(a, v1));
    // Cross-version `eql` compares `mtime + ino` so legacy manifests match current entries.
    try std.testing.expect(OriginId.eql(v1, a));
    try std.testing.expect(OriginId.eql(a, v1));
    // read/write round trip carries ctime; readSized splits v1 from v2.
    var raw: [OriginId.encoded_len]u8 = undefined;
    a.write(&raw);
    const back = OriginId.read(&raw);
    try std.testing.expectEqual(@as(i64, 100), back.ctime_sec);
    try std.testing.expectEqual(@as(i64, 0), back.ctime_nsec);
    try std.testing.expect(back.ctime_known);
    try std.testing.expect(OriginId.eql(a, back));
    const v1_back = OriginId.readSized(raw[0..OriginId.encoded_len_v1]);
    try std.testing.expect(!v1_back.ctime_known);
    try std.testing.expectEqual(@as(i64, 100), v1_back.mtime_sec);
    try std.testing.expectEqual(@as(u64, 7), v1_back.ino);
}

test "preserved-mtime same-size rewrite wipes cache marks via ctime" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-id-ctime");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-id-ctime");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .ctime_sec = 100, .ctime_nsec = 0, .known = true, .ctime_known = true };
    // Pinned-mtime rewrite (`cp -a`): only ctime advanced.
    const id2 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .ctime_sec = 101, .ctime_nsec = 0, .known = true, .ctime_known = true };
    const f = try st.getIdentified("ctime.bin", 16, id1, t0);
    var h: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h, t0));
    try std.testing.expect(st.hasPiece(f, 0, t0));

    const f2 = try st.getIdentified("ctime.bin", 16, id2, t0);
    defer st.releaseFile(f2);
    try std.testing.expectEqual(f, f2);
    st.releaseFile(f);
    try std.testing.expect(!st.hasPiece(f2, 0, t0));
    try std.testing.expect(st.expectedHash(f2, 0, 0) == null);
}

test "older origin mtime does not wipe (NFS attribute lag)" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-id-lag");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-id-lag");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 200, .mtime_nsec = 0, .ino = 7, .known = true };
    const lag = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    const f = try st.getIdentified("lag.bin", 16, id1, t0);
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0));

    const f2 = try st.getIdentified("lag.bin", 16, lag, t0);
    defer st.releaseFile(f2);
    try std.testing.expect(st.hasPiece(f2, 0, t0));
}

test "ino change at the same size wipes cache marks" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-id-ino");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-id-ino");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    const id2 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 8, .known = true };
    const f = try st.getIdentified("ino.bin", 16, id1, t0);
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0));

    const f2 = try st.getIdentified("ino.bin", 16, id2, t0);
    defer st.releaseFile(f2);
    try std.testing.expect(!st.hasPiece(f2, 0, t0));
}

test "sidecar identity trailer wipes a same-size rewrite across restart" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-id-restart");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-id-restart");
    defer sys.deleteTree(std.testing.io, cache_d);

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    const id2 = OriginId{ .mtime_sec = 200, .mtime_nsec = 0, .ino = 7, .known = true };
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        const f = try st.getIdentified("rst.bin", 16, id1, t0);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0));
        try std.testing.expect(st.hasPiece(f, 0, t0));
    }
    {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        const f = try st.getIdentified("rst.bin", 16, id2, t0);
        defer st.releaseFile(f);
        try std.testing.expect(!st.hasPiece(f, 0, t0));
        try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    }
}

test "torn sidecar identity cannot preserve stale pieces across restart" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-torn-id");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-torn-id");
    defer sys.deleteTree(std.testing.io, cache_d);

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    const old_id = OriginId{ .mtime_sec = 100, .ino = 7, .known = true };
    const new_id = OriginId{ .mtime_sec = 200, .ino = 7, .known = true };
    var mb: [c.PATH_MAX]u8 = undefined;
    var blob_buf: [128]u8 = undefined;
    const blob = blk: {
        var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
        defer st.deinit();
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        const f = try st.getIdentified("torn.bin", 16, old_id, 1000);
        defer st.releaseFile(f);
        _ = try st.beginFill(f, 0, 1000);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, 1000));
        break :blk try sys.readFileBuf(&blob_buf, try st.cacheMetaPath(&mb, "torn.bin"));
    };
    const body_len = blob.len - OriginId.encoded_len;
    for (1..OriginId.encoded_len) |extra| {
        {
            var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
            defer st.deinit();
            const path = try st.cacheMetaPath(&mb, "torn.bin");
            try std.testing.expectEqual(@as(i32, 0), sys.writeFile(path, blob[0 .. body_len + extra]));
            const f = try st.getIdentified("torn.bin", 16, new_id, 1000);
            defer st.releaseFile(f);
            try std.testing.expect(!st.hasPiece(f, 0, 1000));
            try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
        }
        {
            var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
            defer st.deinit();
            const f = try st.getIdentified("torn.bin", 16, new_id, 1000);
            defer st.releaseFile(f);
            try std.testing.expect(!st.hasPiece(f, 0, 1000));
        }
    }
}

test "manifest load does not replace a local origin-fill hash" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hash-keep");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hash-keep");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("keep.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    var h_local: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h_local);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h_local, sys.monoSec(std.testing.io)));

    var h_stale: [piece.digest_len]u8 = undefined;
    piece.digest("ABCDEFGHIJKLMNOP", &h_stale);
    var wcb: [128]u8 = undefined;
    const writer_cache = try sys.scratchDir(&wcb, "modelfs-c-hash-keep-w");
    defer sys.deleteTree(std.testing.io, writer_cache);
    var writer = Store.init(gpa, std.testing.io, origin_d, writer_cache, 16);
    defer writer.deinit();
    try std.testing.expectEqual(@as(i32, 0), writer.ensureLayout());
    const wf = try writer.get("keep.bin", 16, sys.monoSec(std.testing.io));
    defer writer.releaseFile(wf);
    try std.testing.expectEqual(@as(u32, 16), (try writer.beginFill(wf, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), writer.completeFill(wf, 0, "ABCDEFGHIJKLMNOP", h_stale, sys.monoSec(std.testing.io)));
    writer.publishManifest(wf);

    f.mu.lockUncancelable(std.testing.io);
    f.manifest_size = null;
    f.manifest_retry_at = 0;
    f.mu.unlock(std.testing.io);
    const got = st.expectedHash(f, 0, 0).?;
    try std.testing.expectEqualSlices(u8, &h_local, &got);
}

test "same-size rewrite does not load a stale origin manifest" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-id-stale-mf");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-id-stale-mf");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const t0: i64 = 1_000;
    const id1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    const id2 = OriginId{ .mtime_sec = 200, .mtime_nsec = 0, .ino = 7, .known = true };
    const f = try st.getIdentified("stale.bin", 16, id1, t0);
    var h: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h, t0));
    st.publishManifest(f);
    try std.testing.expect(st.expectedHash(f, 0, 0) != null);

    {
        var rcb: [128]u8 = undefined;
        const reader_cache = try sys.scratchDir(&rcb, "modelfs-c-id-stale-mf-r");
        defer sys.deleteTree(std.testing.io, reader_cache);
        var reader = Store.init(gpa, std.testing.io, origin_d, reader_cache, 16);
        defer reader.deinit();
        try std.testing.expectEqual(@as(i32, 0), reader.ensureLayout());
        const rf = try reader.getIdentified("stale.bin", 16, id1, t0);
        defer reader.releaseFile(rf);
        const got = reader.expectedHash(rf, 0, 0).?;
        try std.testing.expectEqualSlices(u8, &h, &got);
    }

    const f2 = try st.getIdentified("stale.bin", 16, id2, t0);
    defer st.releaseFile(f2);
    try std.testing.expectEqual(f, f2);
    st.releaseFile(f);
    // Origin still has `id1`'s same-size manifest; must not verify peer fills for `id2`.
    try std.testing.expect(st.expectedHash(f2, 0, 0) == null);
}

test "same-size rewrite does not resurrect hashes from a stale manifest" {
    // After a same-size rewrite (newer mtime), the older still-published manifest for A
    // must not reload A's digests as current.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-stale-mf");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-stale-mf");
    defer sys.deleteTree(std.testing.io, cache_d);

    var tb: [192]u8 = undefined;
    var zb: [192]u8 = undefined;
    const origin_z = try sys.toZ(&zb, try std.mem.print(&tb, "{s}/rw.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, "0123456789abcdef"));

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var ost: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(origin_z, &ost));
    const id1 = OriginId.fromStat(ost);
    const t0: i64 = 1_000;
    const f = try st.getIdentified("rw.bin", 16, id1, t0);
    defer st.releaseFile(f);
    var h_old: [piece.digest_len]u8 = undefined;
    piece.digest("0123456789abcdef", &h_old);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, t0)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", h_old, t0));
    st.publishManifest(f);
    try std.testing.expectEqualSlices(u8, &h_old, &st.expectedHash(f, 0, 0).?);

    // Virtual identity strictly newer than the manifest's mtime.
    const id2 = OriginId{
        .mtime_sec = id1.mtime_sec + 10,
        .mtime_nsec = id1.mtime_nsec,
        .ino = id1.ino,
        .known = true,
    };
    const f2 = try st.getIdentified("rw.bin", 16, id2, t0);
    defer st.releaseFile(f2);
    try std.testing.expectEqual(f, f2);
    try std.testing.expect(!st.hasPiece(f2, 0, t0));
    try std.testing.expect(st.expectedHash(f2, 0, 0) == null);
}

test "cacheStatusPath joins the cache root and bounds the sentinel" {
    var buf: [64]u8 = undefined;
    for ([_][]const u8{ "/cache", "/cache/" }) |cache| {
        const path = try Store.cacheStatusPath(cache, &buf);
        try std.testing.expectEqualStrings("/cache/status.json", std.mem.span(path));
    }
    try std.testing.expectEqualStrings("/status.json", std.mem.span(try Store.cacheStatusPath("/", &buf)));
    const expected = "/cache/status.json";
    const exact = try Store.cacheStatusPath("/cache", buf[0 .. expected.len + 1]);
    try std.testing.expectEqualStrings(expected, std.mem.span(exact));
    try std.testing.expectEqual(@as(u8, 0), buf[expected.len]);
    try std.testing.expectError(error.NameTooLong, Store.cacheStatusPath("/cache", buf[0..expected.len]));
    try std.testing.expectError(error.NameTooLong, Store.cacheStatusPath("/cache", buf[0..0]));
}

test "forgotten entry refuses openCache and saveBits without touching recreated file" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-dead-guard");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-dead-guard");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const rel = "recreated.bin";
    const old_f = try st.get(rel, 16, 1_000);
    defer st.releaseFile(old_f);
    // old_f has cache_fd == -1; forget removes it from st.files and stamps dead.
    st.forget(rel);

    // Recreate a live entry at the same rel and populate its data + sidecar.
    const new_f = try st.get(rel, 16, 1_000);
    defer st.releaseFile(new_f);
    try std.testing.expect(old_f != new_f);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(new_f, 0, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(new_f, 0, "NEWDATA_NEWDATA!", null, 1_000));

    // Forgotten entry refuses `openCache` and `saveBits`.
    try std.testing.expectEqual(@as(i32, -c.ENOENT), st.openCache(old_f));
    old_f.mu.lockUncancelable(std.testing.io);
    const saved = st.saveBits(old_f, false);
    old_f.mu.unlock(std.testing.io);
    try std.testing.expect(!saved);

    // Verify new_f's cached bytes and persisted sidecar bit are untouched.
    var got: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(new_f, &got, 0, 1_000));
    try std.testing.expectEqualStrings("NEWDATA_NEWDATA!", &got);
    var st2 = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st2.deinit();
    const reloaded = try st2.get(rel, 16, 1_000);
    defer st2.releaseFile(reloaded);
    try std.testing.expect(st2.hasPiece(reloaded, 0, 1_000));
}

test "sub-piece copyIntoCache and abortFill skip empty sidecar writes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-empty-meta");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-empty-meta");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 64);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const rel = "stream.bin";
    const f = try st.get(rel, 64, 1_000);
    defer st.releaseFile(f);

    var mbuf: [c.PATH_MAX]u8 = undefined;
    const meta_z = try st.cacheMetaPath(&mbuf, rel);
    var mst: c.struct_stat = undefined;

    // A sub-piece write leaves all bits zero and should not create a sidecar.
    try std.testing.expect(st.copyIntoCache(f, 0, "0123456789abcdef"));
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.lstatPath(meta_z, &mst));

    // A failed fill (abortFill) marks no bit and should not create a sidecar.
    try std.testing.expectEqual(@as(u32, 64), (try st.beginFill(f, 0, 1_000)).len);
    st.abortFill(f, 0, 1_000);
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.lstatPath(meta_z, &mst));

    // A full-piece write sets the bit and persists the sidecar.
    const full: [64]u8 = @splat('A');
    try std.testing.expect(st.copyIntoCache(f, 0, &full));
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(meta_z, &mst));
}

test "publishManifest republishes after in-place piece overwrite" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pub-ow");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pub-ow");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const rel = "over.bin";
    const f = try st.get(rel, 16, 1_000);
    defer st.releaseFile(f);

    const v1 = "0123456789abcdef";
    const v2 = "fedcba9876543210";
    var h1: [piece.digest_len]u8 = undefined;
    var h2: [piece.digest_len]u8 = undefined;
    piece.digest(v1, &h1);
    piece.digest(v2, &h2);

    try std.testing.expect(st.copyIntoCache(f, 0, v1));
    st.publishManifest(f);
    f.mu.lockUncancelable(std.testing.io);
    const dirty_after_first = f.manifest_dirty;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(!dirty_after_first);

    // Overwrite piece 0 in place: hash count stays 1, writes bumps, manifest_dirty sets.
    try std.testing.expect(st.copyIntoCache(f, 0, v2));
    st.publishManifest(f);

    var st2 = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st2.deinit();
    const f2 = try st2.get(rel, 16, 1_000);
    defer st2.releaseFile(f2);
    try std.testing.expectEqualSlices(u8, &h2, &st2.expectedHash(f2, 0, 0).?);
}

test "cullBatch punches an unclaimed disk orphan once without spinning" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-unclaimed-batch");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-unclaimed-batch");
    defer sys.deleteTree(std.testing.io, cache_d);

    const ps: u32 = 4096;
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, ps);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Plant an unclaimed disk orphan (data file with real blocks, no sidecar).
    var dbuf: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&dbuf, "orphan.bin");
    const payload: [ps * 2]u8 = @splat('X');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(dp, &payload));

    const punched = st.cullBatch(10_000, 16);
    try std.testing.expectEqual(@as(u32, 1), punched);
    try std.testing.expectEqual(@as(u64, 1), st.stats.pieces_culled.load(.monotonic));
}

test "cullBatch punches nothing when the cache data path does not fit" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-cull-long");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-cull-long");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Cache root past `PATH_MAX`: both disk-cull entry points refuse cleanly (0/false).
    var long_buf: [c.PATH_MAX + 64]u8 = undefined;
    @memset(&long_buf, 'x');
    const long_cache = long_buf[0 .. c.PATH_MAX - 2];
    var st = Store.init(gpa, std.testing.io, origin_d, long_cache, 4096);
    defer st.deinit();

    try std.testing.expectEqual(@as(u32, 0), st.cullBatch(10_000, 16));
    try std.testing.expect(!st.cullOneOnDisk(10_000));
    try std.testing.expectEqual(@as(u64, 0), st.stats.pieces_culled.load(.monotonic));
}

test "cullBatch punches multiple pieces across memory and disk victims in one round" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-cullbatch");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-cullbatch");
    defer sys.deleteTree(std.testing.io, cache_d);

    const ps: u32 = 4096;
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, ps);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Populate a 3-piece cached file, then verify cullBatch punches all 3 in one call.
    const f = try st.get("batch.bin", ps * 3, 1_000);
    defer st.releaseFile(f);
    var page: [ps]u8 = @splat('Z');
    for (0..3) |pi| {
        try std.testing.expectEqual(@as(u32, ps), (try st.beginFill(f, @intCast(pi), 1_000)).len);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, @intCast(pi), &page, null, 1_000));
    }
    try std.testing.expectEqual(@as(u32, 3), st.cullBatch(1_000 + Store.recency_secs + 10, 16));
    for (0..3) |pi| {
        try std.testing.expect(!st.bitSet(f, @intCast(pi)));
    }
}

test "beginXfer fast path and lockContent serialize via content_active" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-xfer-fast");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-xfer-fast");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    const f = try st.get("fast.bin", 16, 1_000);
    defer st.releaseFile(f);

    // Uncontended beginXfer runs lock-free (does not touch content_mu).
    st.beginXfer(f);
    try std.testing.expect(f.xferBusy());
    st.endXfer(f);
    try std.testing.expect(!f.xferBusy());

    // When lockContent is held, beginXfer blocks until unlockContent.
    st.lockContent(f);
    var entered = std.atomic.Value(bool).init(false);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, file: *Store.Cached, done: *std.atomic.Value(bool)) void {
            s.beginXfer(file);
            done.store(true, .release);
            s.endXfer(file);
        }
    }.run, .{ &st, f, &entered });
    sys.sleepMs(std.testing.io, 10);
    try std.testing.expect(!entered.load(.acquire));
    st.unlockContent(f);
    t.join();
    try std.testing.expect(entered.load(.acquire));
    try std.testing.expect(!f.xferBusy());
}

test "beginFill wakes waiters via fill_cond on completeFill and forget" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-fillcond");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-fillcond");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Case 1: concurrent waiter wakes with .filled once the owner completes.
    {
        const f = try st.get("wake-fill.bin", 16, 1_000);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
        var outcome: ?Store.FillClaim = null;
        const t = try std.Thread.spawn(.{}, struct {
            fn run(s: *Store, file: *Store.Cached, out: *?Store.FillClaim) void {
                out.* = s.beginFill(file, 0, 1_000) catch null;
            }
        }.run, .{ &st, f, &outcome });
        sys.sleepMs(std.testing.io, 10);
        const page: [16]u8 = @splat('A');
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &page, null, 1_000));
        t.join();
        try std.testing.expectEqual(@as(?Store.FillClaim, .filled), outcome);
    }

    // Case 2: concurrent waiter wakes with .raced when forget evicts the entry.
    {
        const f = try st.get("wake-forget.bin", 16, 1_000);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
        var outcome: ?Store.FillClaim = null;
        const t = try std.Thread.spawn(.{}, struct {
            fn run(s: *Store, file: *Store.Cached, out: *?Store.FillClaim) void {
                out.* = s.beginFill(file, 0, 1_000) catch null;
            }
        }.run, .{ &st, f, &outcome });
        sys.sleepMs(std.testing.io, 10);
        st.forget("wake-forget.bin");
        t.join();
        try std.testing.expectEqual(@as(?Store.FillClaim, .raced), outcome);
    }
}

test "cullBatch paginates past more than idle_sample_cap pinned or empty entries" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-cullpage");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-cullpage");
    defer sys.deleteTree(std.testing.io, cache_d);

    const ps: u32 = 4096;
    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, ps);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // 35 older empty/pinned entries (> `idle_sample_cap = 32`) before 1 newer cullable
    // entry: cursor pagination must advance past them and punch the 36th entry.
    var nbuf: [32]u8 = undefined;
    for (0..35) |i| {
        const name = try std.mem.print(&nbuf, "older-{d:0>3}.bin", .{i});
        const f = try st.get(name, ps, @intCast(100 + i));
        st.releaseFile(f);
    }
    const target = try st.get("z-target.bin", ps * 2, 200);
    defer st.releaseFile(target);
    const page: [ps]u8 = @splat('Q');
    for (0..2) |pi| {
        try std.testing.expectEqual(@as(u32, ps), (try st.beginFill(target, @intCast(pi), 200)).len);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(target, @intCast(pi), &page, null, 200));
    }

    const punched = st.cullBatch(200 + Store.recency_secs + 10, 4);
    try std.testing.expectEqual(@as(u32, 2), punched);
    try std.testing.expect(!st.bitSet(target, 0));
    try std.testing.expect(!st.bitSet(target, 1));
}

test "Store.claimHydrateBuf reuses pooled slots within budget" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hpool");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hpool");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 4096);
    defer st.deinit();

    const b1 = st.claimHydrateBuf().?;
    try std.testing.expectEqual(@as(usize, 4096), b1.bytes.len);
    try std.testing.expect(b1.slot != null);
    const p1 = b1.bytes.ptr;

    const b2 = st.claimHydrateBuf().?;
    try std.testing.expect(b2.slot != null);
    try std.testing.expect(b2.slot.? != b1.slot.?);
    b1.release();
    b2.release();

    const b3 = st.claimHydrateBuf().?;
    defer b3.release();
    try std.testing.expectEqual(p1, b3.bytes.ptr);
}

test "reapIdle Phase 2 preserves cache_fd when entry is still referenced" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-reapfd");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-reapfd");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 4096);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("held.bin", 4096, 100);
    const fd0 = st.openCache(f);
    try std.testing.expect(fd0 >= 0);

    // Caller holds a ref (`refs == 2`): `reapIdle` skips closing fd or evicting.
    st.reapIdle(1_000, 100);
    try std.testing.expectEqual(fd0, f.cache_fd);

    // Mark piece 0 and drop caller ref so `reapIdle` closes the idle fd without evicting.
    const page: [4096]u8 = @splat('R');
    try std.testing.expectEqual(@as(u32, 4096), (try st.beginFill(f, 0, 100)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &page, null, 100));
    st.releaseFile(f);

    st.reapIdle(1_000, 100);
    const f2 = st.lookupRef("held.bin").?;
    defer st.releaseFile(f2);
    try std.testing.expectEqual(@as(c_int, -1), f2.cache_fd);
}

test "completeFill shared content_mu permits concurrent beginXfer without blocking" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-sharedfill");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-sharedfill");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("shared.bin", 32, 1_000);
    defer st.releaseFile(f);

    // Shared `content_mu` (`completeFill`) leaves `content_active = false`, keeping `beginXfer` lock-free.
    f.content_mu.lockSharedUncancelable(std.testing.io);
    defer f.content_mu.unlockShared(std.testing.io);
    try std.testing.expect(!f.content_active.load(.seq_cst));
    st.beginXfer(f);
    try std.testing.expect(f.xferBusy());
    st.endXfer(f);

    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    var marked = false;
    const page: [16]u8 = @splat('S');
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &page, null, 1_000, &marked));
    try std.testing.expect(marked);
}

test "distrust serializes on content_mu and copyIntoCacheLocked refuses stale writes gen" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-distrust-race");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-distrust-race");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("race-dist.bin", 16, 1_000);
    defer st.releaseFile(f);
    const page: [16]u8 = @splat('D');
    try std.testing.expect(st.copyIntoCache(f, 0, &page));
    try std.testing.expect(st.bitSet(f, 0));

    // Part A: `distrust` waits for exclusive `content_mu`, then clears marks and sidecar.
    st.lockContent(f);
    var done = std.atomic.Value(bool).init(false);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, d: *std.atomic.Value(bool)) void {
            s.distrust("race-dist.bin");
            d.store(true, .release);
        }
    }.run, .{ &st, &done });
    sys.sleepMs(std.testing.io, 15);
    try std.testing.expect(!done.load(.acquire));
    st.unlockContent(f);
    t.join();
    try std.testing.expect(done.load(.acquire));
    try std.testing.expect(!st.bitSet(f, 0));

    // Part B: `distrust` OOM fallback bumping `writes` causes `copyIntoCacheLocked` to skip mark/save.
    st.lockContent(f);
    defer st.unlockContent(f);
    f.mu.lockUncancelable(std.testing.io);
    const stale_writes = f.writes;
    f.writes += 1;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(!st.copyIntoCacheLocked(f, 0, &page, null, stale_writes));
    try std.testing.expect(!st.bitSet(f, 0));
    var mbuf: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mbuf, "race-dist.bin");
    var mst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.lstatPath(mp, &mst));
}

test "finishPiece persists sidecar via sidecar_mu and coalesces saved_bits_gen" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-sidecar-gc");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-sidecar-gc");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("gc.bin", 32, 1_000);
    defer st.releaseFile(f);
    const page: [16]u8 = @splat('G');
    for (0..2) |pi| {
        try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, @intCast(pi), 1_000)).len);
        var marked = false;
        try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, @intCast(pi), &page, null, 1_000, &marked));
        try std.testing.expect(marked);
    }

    var mbuf: [c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mbuf, "gc.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var side = try piece.Bitfield.decode(gpa, blob, 16, 32);
    defer side.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 2), side.filled());

    // Group-commit coalescing: `saved_bits_gen >= target_gen` skips disk I/O.
    f.mu.lockUncancelable(std.testing.io);
    const saved = f.saved_bits_gen;
    try std.testing.expectEqual(f.bits_gen, saved);
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(i32, 0), sys.unlink(mp));
    st.persistSidecar(f, saved);
    var mst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.lstatPath(mp, &mst));
}

test "finishPiece leaves manifest_dirty clean when digest already matches" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-mfdirty");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-mfdirty");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("mf.bin", 32, 1_000);
    defer st.releaseFile(f);
    const p0: [16]u8 = @splat('A');
    const p1: [16]u8 = @splat('B');
    var h0: [piece.digest_len]u8 = undefined;
    var h1: [piece.digest_len]u8 = undefined;
    piece.digest(&p0, &h0);
    piece.digest(&p1, &h1);

    // Seed piece 0's digest as if loaded from origin manifest (manifest_dirty = false).
    f.mu.lockUncancelable(std.testing.io);
    try f.hashes.put(gpa, 0, h0);
    f.manifest_dirty = false;
    f.mu.unlock(std.testing.io);

    // Hydrating piece 0 with the matching digest must NOT dirty the manifest.
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &p0, h0, 1_000, &marked));
    try std.testing.expect(marked);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(!f.manifest_dirty);
    f.mu.unlock(std.testing.io);

    // Hydrating piece 1 with a new digest MUST dirty the manifest.
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 1, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 1, &p1, h1, 1_000, &marked));
    try std.testing.expect(marked);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f.manifest_dirty);
    f.mu.unlock(std.testing.io);
}

test "sub-piece unmarked writes skip cache file creation and patch marked pieces" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-subwrite");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-subwrite");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 64);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Sub-piece 16B writes into 64B pieces (empty `fullCover`, no marks) do not create `cache/data/sub.bin`.
    const chunk: [16]u8 = @splat('W');
    st.cacheFillIdentified("sub.bin", 16, 0, &chunk, OriginId{}, 1_000);
    st.cacheFillIdentified("sub.bin", 32, 16, &chunk, OriginId{}, 1_000);

    const f = st.lookupRef("sub.bin").?;
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(c_int, -1), f.cache_fd);
    try std.testing.expect(st.wroteLocally(f));
    var dbuf: [c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&dbuf, "sub.bin");
    var dst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.lstatPath(dp, &dst));

    // Full 64B piece opens `cache_fd` and marks piece 0; later sub-piece patch updates cached bytes.
    const full: [64]u8 = @splat('F');
    st.cacheFillIdentified("sub.bin", 64, 0, &full, OriginId{}, 1_000);
    try std.testing.expect(st.bitSet(f, 0));
    try std.testing.expect(f.cache_fd >= 0);

    const patch: [8]u8 = @splat('P');
    try std.testing.expect(st.copyIntoCache(f, 4, &patch));
    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, 1_000));
    try std.testing.expectEqualSlices(u8, "FFFFPPPPPPPPFFFF", &rd);
}

test "reconcile re-checks origin_id under sidecar_mu and wipes on concurrent conflict" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-reconcile-adopt");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-reconcile-adopt");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Live entry with unknown origin_id and piece 0 cached.
    const f = try st.get("adopt.bin", 16, 1_000);
    defer st.releaseFile(f);
    const page: [16]u8 = @splat('A');
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &page, null, 1_000));
    try std.testing.expect(st.bitSet(f, 0));

    // Hold `sidecar_mu` so thread 1 (`idB`) pauses with `need_adopt == true`, then stamp
    // `idA`; on resume thread 1 must re-check under `sidecar_mu -> f.mu` and wipe instead of clobbering `idA`.
    const id_a = OriginId{ .known = true, .ino = 100, .mtime_sec = 10, .mtime_nsec = 0 };
    const id_b = OriginId{ .known = true, .ino = 200, .mtime_sec = 20, .mtime_nsec = 0 };

    f.sidecar_mu.lockUncancelable(std.testing.io);
    var thread_err: ?anyerror = null;
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, file: *Store.Cached, id: OriginId, err: *?anyerror) void {
            _ = s.reconcile(file, 16, id) catch |e| {
                err.* = e;
            };
        }
    }.run, .{ &st, f, id_b, &thread_err });
    sys.sleepMs(std.testing.io, 15);
    f.mu.lockUncancelable(std.testing.io);
    f.origin_id = id_a;
    f.mu.unlock(std.testing.io);
    f.sidecar_mu.unlock(std.testing.io);
    t.join();
    // A swallowed error in the racing thread must not masquerade as a pass:
    // the wipes/asserts below would still run against the pre-race state.
    if (thread_err) |e| return e;

    f.mu.lockUncancelable(std.testing.io);
    defer f.mu.unlock(std.testing.io);
    try std.testing.expect(OriginId.eql(f.origin_id, id_b));
    try std.testing.expect(!f.bits.get(0));
}

test "readServedLocked clamps cache reads to shrunk entry size and falls back to origin on unmarked pieces" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-readclamp");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-readclamp");
    defer sys.deleteTree(std.testing.io, cache_d);

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try sys.joinZ(&pbuf, origin_d, "shrink-read.bin");
    const origin_body: [20]u8 = @splat('O');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, &origin_body));

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Open a 32-byte entry and populate cache_fd at 32 bytes.
    const f = try st.get("shrink-read.bin", 32, 1_000);
    defer st.releaseFile(f);
    const body: [32]u8 = @splat('Z');
    try std.testing.expect(st.copyIntoCache(f, 0, &body));

    // Under `xfer`, `reconcile` shrinks `f.size` (32 -> 20) while deferring `ftruncate`,
    // wiping `f.bits`, and raising `invalPending()` until transfers drain.
    var buf: [16]u8 = undefined;
    var hit = true;
    {
        st.beginXfer(f);
        defer st.endXfer(f);
        _ = try st.reconcile(f, 20, OriginId{});
        try std.testing.expect(f.invalPending());
        try std.testing.expectEqual(Store.FillClaim.raced, try st.beginFill(f, 1, 1_000));

        // Subcase A: unmarked piece 1 -> `readServedClaimed` falls back to origin and clamps to 4B.
        try std.testing.expectEqual(@as(isize, 4), st.readServedClaimed(f, &buf, 16, 1_000, &hit));
        try std.testing.expect(!hit);
        try std.testing.expectEqualSlices(u8, "OOOO", buf[0..4]);
    }
    try std.testing.expect(!f.invalPending());

    // Subcase B: after pre-shrink `xfer` drains (`truncate_deferred == true`, `cache_fd` still 32B),
    // refill 4B piece 1 and verify `readServedClaimed` clamps to 4B ([16..20)) and 0 at EOF.
    st.beginXfer(f);
    defer st.endXfer(f);
    const tail: [4]u8 = @splat('C');
    try std.testing.expectEqual(@as(u32, 4), (try st.beginFill(f, 1, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 1, &tail, null, 1_000, &marked));
    try std.testing.expect(marked);
    hit = false;
    try std.testing.expectEqual(@as(isize, 4), st.readServedClaimed(f, &buf, 16, 1_000, &hit));
    try std.testing.expect(hit);
    try std.testing.expectEqualSlices(u8, "CCCC", buf[0..4]);
    // Reading at or past EOF (off=20) must return 0 (EOF).
    try std.testing.expectEqual(@as(isize, 0), st.readServedClaimed(f, &buf, 20, 1_000, &hit));
}

test "invalPending blocks completeFillMarked overwrite of cache_fd until active xfer drains" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-invalxfer");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-invalxfer");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("torn.bin", 16, 1_000);
    defer st.releaseFile(f);
    const v1: [16]u8 = @splat('A');
    const v2: [16]u8 = @splat('B');
    try std.testing.expect(st.copyIntoCache(f, 0, &v1));
    const cfd = st.openCache(f);
    try std.testing.expect(cfd >= 0);

    // Two readers hold `xfer`; overwrite clears bit 0 and sets `invalPending()` without touching `cache_fd`.
    st.beginXfer(f);
    st.beginXfer(f);
    try std.testing.expect(!st.copyIntoCache(f, 0, &v2));
    try std.testing.expect(!st.bitSet(f, 0));
    try std.testing.expect(f.invalPending());

    // Dropping one of two xfers (2 -> 1) MUST keep invalPending() set.
    st.endXfer(f);
    try std.testing.expect(f.invalPending());
    try std.testing.expectEqual(Store.FillClaim.raced, try st.beginFill(f, 0, 1_000));

    // Pre-claimed `completeFillMarked` skips `writePieceFd` while `invalPending()` so V1 stays intact.
    f.mu.lockUncancelable(std.testing.io);
    try f.filling.put(gpa, 0, f.writes);
    f.mu.unlock(std.testing.io);
    var marked = true;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &v2, null, 1_000, &marked));
    try std.testing.expect(!marked);
    var disk: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), sys.preadAll(cfd, &disk, 0));
    try std.testing.expectEqualSlices(u8, &v1, &disk);

    // Dropping the last xfer (1 -> 0) clears invalPending() and refills resume.
    st.endXfer(f);
    try std.testing.expect(!f.invalPending());
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &v2, null, 1_000, &marked));
    try std.testing.expect(marked);
    try std.testing.expectEqual(@as(isize, 16), sys.preadAll(cfd, &disk, 0));
    try std.testing.expectEqualSlices(u8, &v2, &disk);
}

test "reconcile heals deferred bitfield resize and ftruncate after xfer ends" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-heal");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-heal");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Subcase A: deferred grow under `xfer` preserves piece 0 once healed; piece 1 stays unmarkable until then.
    const fg = try st.get("grow-heal.bin", 16, 1_000);
    defer st.releaseFile(fg);
    const p0: [16]u8 = @splat('A');
    const p1: [16]u8 = @splat('B');
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(fg, 0, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(fg, 0, &p0, null, 1_000, &marked));
    try std.testing.expect(marked);

    st.beginXfer(fg);
    st.lockContentAndState(fg);
    st.growToLocked(fg, 32);
    const gen_before = fg.bits_gen;
    try std.testing.expectEqual(@as(u32, 1), fg.bits.nbits);
    st.unlockContentAndState(fg);

    // Undersized `bits`: piece 1 `beginFill` returns `.raced` and `completeFillMarked` skips without bumping `bits_gen`.
    try std.testing.expectEqual(Store.FillClaim.raced, try st.beginFill(fg, 1, 1_000));
    try std.testing.expectEqual(Store.RangeReady.mismatch, st.pieceReady(fg, 1, 16));
    try std.testing.expectEqual(Store.RangeReady.mismatch, st.touchRangeMatches(fg, .{ .off = 16, .len = 16 }, 32, 1_000));
    marked = true;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(fg, 1, &p1, null, 1_000, &marked));
    try std.testing.expect(!marked);
    fg.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(gen_before, fg.bits_gen);
    fg.mu.unlock(std.testing.io);
    st.endXfer(fg);

    // Idle `reconcile(32)` heals `bits.nbits -> 2` preserving piece 0; piece 1 now marks cleanly.
    const fg2 = try st.get("grow-heal.bin", 32, 1_000);
    defer st.releaseFile(fg2);
    fg.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u32, 2), fg.bits.nbits);
    try std.testing.expect(fg.bits.get(0));
    try std.testing.expect(!fg.bits.get(1));
    fg.mu.unlock(std.testing.io);

    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(fg, 1, 1_000)).len);
    marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(fg, 1, &p1, null, 1_000, &marked));
    try std.testing.expect(marked);
    try std.testing.expect(st.bitSet(fg, 1));

    // Subcase B: same-piece-count shrink under `xfer` defers `ftruncate`; idle `reconcile` applies it.
    const fs = try st.get("shrink-heal.bin", 16, 1_000);
    defer st.releaseFile(fs);
    try std.testing.expect(st.copyIntoCache(fs, 0, &p0));
    st.beginXfer(fs);
    _ = try st.reconcile(fs, 10, OriginId{});
    fs.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(fs.truncate_deferred);
    var st_before: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.fstat(fs.cache_fd, &st_before));
    try std.testing.expectEqual(@as(i64, 16), st_before.st_size);
    fs.mu.unlock(std.testing.io);
    st.endXfer(fs);

    const fs2 = try st.get("shrink-heal.bin", 10, 1_000);
    defer st.releaseFile(fs2);
    fs.mu.lockUncancelable(std.testing.io);
    defer fs.mu.unlock(std.testing.io);
    try std.testing.expect(!fs.truncate_deferred);
    var st_after: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.fstat(fs.cache_fd, &st_after));
    try std.testing.expectEqual(@as(i64, 10), st_after.st_size);
}

test "verifyExpect and healPieceIfGen reject stale write generations on same-size rewrite" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-healgen");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-healgen");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("rewrite.bin", 16, 1_000);
    defer st.releaseFile(f);

    // Unmarked piece -> .not_ready.
    try std.testing.expectEqual(Store.VerifyExpect.not_ready, st.verifyExpect(f, 0, 16, 1_000));

    // Fill without hash -> .unhashed_ready at exact length, .not_ready at wrong length.
    const a_bytes: [16]u8 = @splat('A');
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &a_bytes, null, 1_000, &marked));
    try std.testing.expect(marked);
    try std.testing.expectEqual(Store.VerifyExpect.unhashed_ready, st.verifyExpect(f, 0, 16, 1_000));
    try std.testing.expectEqual(Store.VerifyExpect.not_ready, st.verifyExpect(f, 0, 8, 1_000));

    // Rewrite same size with trusted digest ha (generation w0).
    var ha: [piece.digest_len]u8 = undefined;
    piece.digest(&a_bytes, &ha);
    st.distrust("rewrite.bin");
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &a_bytes, ha, 1_000, &marked));
    const exp0 = st.verifyExpect(f, 0, 16, 1_000);
    try std.testing.expect(exp0 == .hash);
    try std.testing.expectEqualSlices(u8, &ha, &exp0.hash.digest);
    const w0 = exp0.hash.writes;

    // Concurrent same-size rewrite + refill advances writes to w1 > w0.
    const b_bytes: [16]u8 = @splat('B');
    var hb: [piece.digest_len]u8 = undefined;
    piece.digest(&b_bytes, &hb);
    st.distrust("rewrite.bin");
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &b_bytes, hb, 1_000, &marked));

    // Healing against stale generation w0 must return false and preserve piece 0.
    try std.testing.expect(!st.healPieceIfGen(f, 0, w0, exp0.hash.heal_gen, 16));
    try std.testing.expect(st.bitSet(f, 0));

    // ABA guard: two verifiers sample `(w1, hg1)`; first heals and piece refills at same
    // `writes=w1`; second `healPieceIfGen(w1, hg1)` returns false, preserving the refill.
    const exp1 = st.verifyExpect(f, 0, 16, 1_000);
    try std.testing.expect(exp1 == .hash);
    try std.testing.expect(exp1.hash.writes > w0);
    try std.testing.expect(st.healPieceIfGen(f, 0, exp1.hash.writes, exp1.hash.heal_gen, 16));
    try std.testing.expect(!st.bitSet(f, 0));
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &b_bytes, hb, 1_000, &marked));
    try std.testing.expect(st.bitSet(f, 0));
    try std.testing.expect(!st.healPieceIfGen(f, 0, exp1.hash.writes, exp1.hash.heal_gen, 16));
    try std.testing.expect(st.bitSet(f, 0));
    const exp2 = st.verifyExpect(f, 0, 16, 1_000);
    try std.testing.expect(exp2 == .hash);
    try std.testing.expectEqual(exp1.hash.writes, exp2.hash.writes);
    try std.testing.expect(exp2.hash.heal_gen > exp1.hash.heal_gen);
    try std.testing.expect(st.healPieceIfGen(f, 0, exp2.hash.writes, exp2.hash.heal_gen, 16));
    try std.testing.expect(!st.bitSet(f, 0));
}

test "verifyExpect and expectedHash skip manifest loads on local hash hits and discard stale tryLoadManifest outcomes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-skipmf");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-skipmf");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // 2-piece file: piece 0 filled locally with h0, no manifest on origin yet.
    const f = try st.get("skipmf.bin", 32, 1_000);
    defer st.releaseFile(f);
    const p0: [16]u8 = @splat('0');
    const p1: [16]u8 = @splat('1');
    var h0: [piece.digest_len]u8 = undefined;
    var h1: [piece.digest_len]u8 = undefined;
    piece.digest(&p0, &h0);
    piece.digest(&p1, &h1);

    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &p0, h0, 1_000, &marked));

    // Local hash hit (piece 0) and `.not_ready` (piece 1) skip `tryLoadManifest`.
    try std.testing.expect(st.verifyExpect(f, 0, 16, 5_000) == .hash);
    try std.testing.expectEqual(Store.VerifyExpect.not_ready, st.verifyExpect(f, 1, 16, 5_000));
    try std.testing.expectEqualSlices(u8, &h0, &st.expectedHash(f, 0, 5_000).?);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(?u64, null), f.manifest_size);
    try std.testing.expectEqual(@as(i64, 0), f.manifest_retry_at);
    f.mu.unlock(std.testing.io);

    // Stale `tryLoadManifest` (`gen0 != writes` or `size0 != size`) must not clobber retry/size state.
    f.mu.lockUncancelable(std.testing.io);
    f.manifest_loading = true;
    const cur_gen = f.writes;
    const stale_gen = f.writes +% 1;
    const cur_size = f.size;
    f.mu.unlock(std.testing.io);
    _ = st.tryLoadManifest(f, 1, stale_gen, cur_size, 5_000, null, null);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(!f.manifest_loading);
    try std.testing.expectEqual(@as(i64, 0), f.manifest_retry_at);
    try std.testing.expectEqual(@as(?u64, null), f.manifest_size);
    f.manifest_loading = true;
    f.mu.unlock(std.testing.io);
    _ = st.tryLoadManifest(f, 1, cur_gen, cur_size - 1, 5_000, null, null);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(!f.manifest_loading);
    try std.testing.expectEqual(@as(i64, 0), f.manifest_retry_at);
    try std.testing.expectEqual(@as(?u64, null), f.manifest_size);
    f.mu.unlock(std.testing.io);

    // Manifest with conflicting piece 0 + valid piece 1 loads piece 1 while preserving local piece 0 digest.
    var mdir: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(try st.manifestsDirPath(&mdir)), 0o755));
    var mpath: [c.PATH_MAX]u8 = undefined;
    const mp = try st.manifestPath(&mpath, "skipmf.bin");
    const bogus: [piece.digest_len]u8 = @splat(0xEE);
    const ents = [_]piece.ManifestEntry{ .{ .idx = 0, .hash = bogus }, .{ .idx = 1, .hash = h1 } };
    var mbuf: [256]u8 = undefined;
    const blob = try piece.manifestEncode(16, 32, &ents, &mbuf);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(mp, blob));

    const got1 = st.expectedHash(f, 1, 5_000).?;
    try std.testing.expectEqualSlices(u8, &h1, &got1);
    try std.testing.expectEqualSlices(u8, &h0, &st.expectedHash(f, 0, 5_000).?);

    // Dead entry must short-circuit expectedHash before tryLoadManifest.
    const fd = try st.get("deadmf.bin", 32, 1_000);
    defer st.releaseFile(fd);
    st.forget("deadmf.bin");
    try std.testing.expectEqual(@as(?[piece.digest_len]u8, null), st.expectedHash(fd, 0, 5_000));
    fd.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(?u64, null), fd.manifest_size);
    try std.testing.expectEqual(@as(i64, 0), fd.manifest_retry_at);
    fd.mu.unlock(std.testing.io);
}

test "manifest_gen advances on in-place finishPiece digest replacement" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-mfgen");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-mfgen");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("mfgen.bin", 16, 1_000);
    defer st.releaseFile(f);
    const old_h: [piece.digest_len]u8 = @splat(0x11);
    const page: [16]u8 = @splat('N');
    var new_h: [piece.digest_len]u8 = undefined;
    piece.digest(&page, &new_h);

    f.mu.lockUncancelable(std.testing.io);
    try f.hashes.put(gpa, 0, old_h);
    const gen_before = f.manifest_gen;
    const writes_before = f.writes;
    const count_before = f.hashes.count();
    f.mu.unlock(std.testing.io);

    // In-place digest swap via `finishPiece` keeps `writes`/`size`/`hashes.count()` equal
    // but bumps `manifest_gen` so an in-flight `publishManifest` cannot clear `manifest_dirty`.
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &page, new_h, 1_000, &marked));
    try std.testing.expect(marked);

    f.mu.lockUncancelable(std.testing.io);
    defer f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(writes_before, f.writes);
    try std.testing.expectEqual(count_before, f.hashes.count());
    try std.testing.expect(f.manifest_dirty);
    try std.testing.expect(f.manifest_gen > gen_before);
}

test "two-epoch xfer clears invalPending under overlapping post-invalidation readers" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-xfer2ep");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-xfer2ep");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("ep.bin", 16, 1_000);
    defer st.releaseFile(f);
    const v1: [16]u8 = @splat('A');
    const v2: [16]u8 = @splat('B');
    try std.testing.expect(st.copyIntoCache(f, 0, &v1));

    // R1 claims epoch 0; invalidation marks epoch 0 draining and flips `active_epoch` to 1.
    const ep1 = st.beginXferEpoch(f);
    try std.testing.expect(!st.copyIntoCache(f, 0, &v2));
    try std.testing.expect(f.invalPending());

    // Reader R2 arrives while R1 is still active -> lands in undrained epoch 1.
    const ep2 = st.beginXferEpoch(f);
    try std.testing.expect(ep2 != ep1);
    try std.testing.expect(f.invalPending());

    // R1 exits -> epoch 0 drains to 0, clearing `invalPending` immediately while R2 holds epoch 1.
    st.endXferEpoch(f, ep1);
    try std.testing.expect(!f.invalPending());
    try std.testing.expect(f.xferBusy());
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &v2, null, 1_000, &marked));
    try std.testing.expect(marked);
    st.endXferEpoch(f, ep2);
    try std.testing.expect(!f.xferBusy());
}

test "cull_empty negative cache skips empty entries in cullMemBatch and clears on refill" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-cullempty");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-cullempty");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const f = try st.get("empty-cull.bin", 16, 1_000);
    defer st.releaseFile(f);
    const body: [16]u8 = @splat('E');
    try std.testing.expect(st.copyIntoCache(f, 0, &body));
    try std.testing.expect(!f.cull_empty.load(.acquire));

    // Punching last piece sets `cull_empty = true` so future `cullMemBatch` skips it.
    try std.testing.expectEqual(@as(u32, 1), st.cullMemBatch(2_000, 4));
    try std.testing.expect(f.cull_empty.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), st.cullMemBatch(2_000, 4));

    // Refilling piece 0 clears cull_empty so the entry becomes cullable again.
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 2_000)).len);
    var marked = false;
    try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(f, 0, &body, null, 2_000, &marked));
    try std.testing.expect(marked);
    try std.testing.expect(!f.cull_empty.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), st.cullMemBatch(3_000, 4));
}

test "applyWriteThrough refuses zombie resurrection after unlink and forgets on concurrent truncate" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-wbase");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-wbase");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const payload: [16]u8 = @splat('W');

    // Subcase A: forgotten live entry between `snapshotWriteBase` and `applyWriteThrough` inserts no zombie.
    {
        const f = try st.get("gone.bin", 16, 1_000);
        defer st.releaseFile(f);
        const base = st.snapshotWriteBase("gone.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        st.forget("gone.bin");
        st.applyWriteThrough(base, "gone.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("gone.bin") == null);
    }

    // Subcase B: null pre-write entry raced by `forget` (`purge_epoch` bump) inserts no zombie.
    {
        const base = st.snapshotWriteBase("gone2.bin");
        st.forget("gone2.bin");
        st.applyWriteThrough(base, "gone2.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("gone2.bin") == null);
    }

    // Subcase C: concurrent `writes` bump detaches via `detachAndDistrust` while preserving pins.
    {
        const f = try st.get("trunc.bin", 16, 1_000);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(i32, 0), st.setPin("trunc.bin", true));
        const base = st.snapshotWriteBase("trunc.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        _ = try st.reconcile(f, 0, OriginId{});
        st.applyWriteThrough(base, "trunc.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("trunc.bin") == null);
        try std.testing.expect(st.pinExists("trunc.bin"));
    }

    // Subcase D: `.raced_purge` with a newly inserted reader entry detaches that live entry.
    {
        const base = st.snapshotWriteBase("cold-race.bin");
        st.forget("unrelated.bin");
        const f_stale = try st.get("cold-race.bin", 16, 1_000);
        defer st.releaseFile(f_stale);
        const old_bytes: [16]u8 = @splat('O');
        try std.testing.expect(st.copyIntoCache(f_stale, 0, &old_bytes));
        st.applyWriteThrough(base, "cold-race.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("cold-race.bin") == null);
    }

    // Subcase E: `bf` dead with a replacement live entry -> `applyWriteThrough` detaches replacement.
    {
        const f1 = try st.get("repl.bin", 16, 1_000);
        defer st.releaseFile(f1);
        const base = st.snapshotWriteBase("repl.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        st.detachAndDistrust("repl.bin");
        const f2 = try st.get("repl.bin", 16, 1_000);
        defer st.releaseFile(f2);
        try std.testing.expect(st.copyIntoCache(f2, 0, &payload));
        st.applyWriteThrough(base, "repl.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("repl.bin") == null);
    }

    // Subcase F: `foreign_ino` or `external_grow` detaches instead of adopting over stale pieces.
    {
        const id1 = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 100, .known = true };
        const id2 = OriginId{ .mtime_sec = 20, .mtime_nsec = 0, .ino = 200, .known = true };
        const f = try st.getIdentified("ino-swap.bin", 32, id1, 1_000);
        defer st.releaseFile(f);
        const old32: [32]u8 = @splat('A');
        try std.testing.expect(st.copyIntoCache(f, 0, &old32));
        const base = st.snapshotWriteBase("ino-swap.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        st.applyWriteThrough(base, "ino-swap.bin", 32, 4, 0, "XXXX", id2, 1_000);
        try std.testing.expect(st.lookupRef("ino-swap.bin") == null);
    }

    // Subcase G: `detachAndDistrust` unlinks both `data/` and `meta/` (orphan-inode isolation), keeping `pin/`.
    {
        const f = try st.get("iso.bin", 16, 1_000);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(i32, 0), st.setPin("iso.bin", true));
        try std.testing.expect(st.copyIntoCache(f, 0, &payload));
        var db: [c.PATH_MAX]u8 = undefined;
        var mb: [c.PATH_MAX]u8 = undefined;
        const dp = try st.cacheDataPath(&db, "iso.bin");
        const mp = try st.cacheMetaPath(&mb, "iso.bin");
        var stbuf: c.struct_stat = undefined;
        try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(dp, &stbuf));
        try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &stbuf));
        st.detachAndDistrust("iso.bin");
        try std.testing.expect(st.lookupRef("iso.bin") == null);
        try std.testing.expect(sys.lstatPath(dp, &stbuf) != 0);
        try std.testing.expect(sys.lstatPath(mp, &stbuf) != 0);
        try std.testing.expect(st.pinExists("iso.bin"));
    }

    // Subcase H: identical-content rewrite still bumps `write_seq` (even with `writes`
    // unchanged on fast path) so an out-of-order stale writer detaches.
    {
        const id0 = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 300, .known = true };
        const id1 = OriginId{ .mtime_sec = 11, .mtime_nsec = 0, .ino = 300, .known = true };
        const id2 = OriginId{ .mtime_sec = 12, .mtime_nsec = 0, .ino = 300, .known = true };
        const aaaa: [16]u8 = @splat('A');
        const bbbb: [16]u8 = @splat('B');
        const f = try st.getIdentified("seq.bin", 16, id0, 1_000);
        defer st.releaseFile(f);
        var ha: [piece.digest_len]u8 = undefined;
        piece.digest(&aaaa, &ha);
        try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 0, 1_000)).len);
        try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &aaaa, ha, 1_000));

        // Both W2 ("BBBB") and W1 ("AAAA") snapshot before either applies.
        const base_w2 = st.snapshotWriteBase("seq.bin");
        defer if (base_w2.file) |bf| st.releaseFile(bf);
        const base_w1 = st.snapshotWriteBase("seq.bin");
        defer if (base_w1.file) |bf| st.releaseFile(bf);

        // W1 hits identical-content fast path (`writes` stays 0, `write_seq`: 0 -> 1).
        st.applyWriteThrough(base_w1, "seq.bin", 16, 16, 0, &aaaa, id2, 1_000);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 0), f.writes);
        try std.testing.expectEqual(@as(u64, 1), f.write_seq);
        f.mu.unlock(std.testing.io);

        // W2 stale bytes hit `write_seq` mismatch -> detaches instead of writing "BBBB".
        st.applyWriteThrough(base_w2, "seq.bin", 16, 16, 0, &bbbb, id1, 1_000);
        try std.testing.expect(st.lookupRef("seq.bin") == null);
    }

    // Subcase I: openCacheReadOnly never creates or truncates cache/data/<rel>.
    {
        try std.testing.expectEqual(@as(i32, -c.ENOENT), st.openCacheReadOnly("ro-missing.bin"));
        const f = try st.get("ro-exist.bin", 32, 1_000);
        defer st.releaseFile(f);
        const big: [32]u8 = @splat('Z');
        try std.testing.expect(st.copyIntoCache(f, 0, &big));
        const rfd = st.openCacheReadOnly("ro-exist.bin");
        try std.testing.expect(rfd >= 0);
        defer sys.close(rfd);
        var stbuf: c.struct_stat = undefined;
        try std.testing.expectEqual(@as(i32, 0), c.fstat(rfd, &stbuf));
        try std.testing.expectEqual(@as(i64, 32), stbuf.st_size);
    }
}

test "applyTruncate, warmupCreated, and getIdentifiedReadOnly guard concurrent races" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-tr-guard");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-tr-guard");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Subcase A: concurrent grow before `applyTruncate` detaches instead of stamping stale size 16.
    {
        const f = try st.get("tr-a.bin", 32, 1_000);
        defer st.releaseFile(f);
        const base = st.snapshotWriteBase("tr-a.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        const d16: [16]u8 = @splat('X');
        const wb = st.snapshotWriteBase("tr-a.bin");
        defer if (wb.file) |bf| st.releaseFile(bf);
        st.applyWriteThrough(wb, "tr-a.bin", 32, 32, 16, &d16, OriginId{}, 1_000);
        try std.testing.expectEqual(@as(i32, 0), st.applyTruncate(base, "tr-a.bin", 16, 32, OriginId{}));
        try std.testing.expect(st.lookupRef("tr-a.bin") == null);
    }

    // Subcase B: unlink+recreate (new inode) before `applyTruncate` detaches instead of truncating new inode.
    {
        const id_a = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 101, .known = true };
        const id_b = OriginId{ .mtime_sec = 20, .mtime_nsec = 0, .ino = 202, .known = true };
        const f1 = try st.getIdentified("tr-b.bin", 32, id_a, 1_000);
        defer st.releaseFile(f1);
        const base = st.snapshotWriteBase("tr-b.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        st.forget("tr-b.bin");
        const f2 = try st.getIdentified("tr-b.bin", 64, id_b, 1_000);
        defer st.releaseFile(f2);
        try std.testing.expectEqual(@as(i32, 0), st.applyTruncate(base, "tr-b.bin", 8, 64, id_b));
        try std.testing.expect(st.lookupRef("tr-b.bin") == null);
    }

    // Subcase C: same-size `applyTruncate` wipes bits/hashes and bumps `writes` + `write_seq`.
    {
        const f = try st.get("tr-c.bin", 16, 1_000);
        defer st.releaseFile(f);
        const payload: [16]u8 = @splat('C');
        try std.testing.expect(st.copyIntoCache(f, 0, &payload));
        try std.testing.expect(st.hasPiece(f, 0, 1_000));
        const base = st.snapshotWriteBase("tr-c.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        try std.testing.expectEqual(@as(i32, 0), st.applyTruncate(base, "tr-c.bin", 16, 16, OriginId{}));
        try std.testing.expect(!st.hasPiece(f, 0, 1_000));
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u32, 0), f.hashes.count());
        try std.testing.expectEqual(base.writes + 1, f.writes);
        try std.testing.expectEqual(base.write_seq + 1, f.write_seq);
        f.mu.unlock(std.testing.io);
        // FUSE replay (identical known identity/size, untouched generations) must be a no-op
        // without re-wiping, bumping generations past `base + 1`, or detaching.
        f.mu.lockUncancelable(std.testing.io);
        const applied_id = OriginId{ .mtime_sec = 30, .mtime_nsec = 0, .ino = 303, .known = true };
        f.origin_id = applied_id;
        f.truncate_applied_id = applied_id;
        f.truncate_applied_size = 16;
        f.truncate_applied_writes = f.writes;
        f.truncate_applied_write_seq = f.write_seq;
        f.truncate_applied_bits_gen = f.bits_gen;
        f.truncate_applied = true;
        const applied_writes = f.writes;
        const applied_seq = f.write_seq;
        f.mu.unlock(std.testing.io);
        const replay_base = st.snapshotWriteBase("tr-c.bin");
        defer if (replay_base.file) |bf| st.releaseFile(bf);
        try std.testing.expectEqual(@as(i32, 0), st.applyTruncate(replay_base, "tr-c.bin", 16, 16, applied_id));
        if (st.lookupRef("tr-c.bin")) |found| {
            defer st.releaseFile(found);
            try std.testing.expect(found == f);
        } else {
            try std.testing.expect(false);
        }
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(applied_writes, f.writes);
        try std.testing.expectEqual(applied_seq, f.write_seq);
        try std.testing.expectEqual(@as(u64, 16), f.size);
        f.mu.unlock(std.testing.io);
    }

    // Subcase D: warmupCreated backs off without clobbering a live entry's size.
    {
        var pb: [256]u8 = undefined;
        var zb: [256]u8 = undefined;
        const ofp = try std.mem.print(&pb, "{s}/tr-d.bin", .{origin_d});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, ofp), ""));
        const live = try st.get("tr-d.bin", 64, 1_000);
        defer st.releaseFile(live);
        try st.warmupCreated("tr-d.bin", 1_000);
        live.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 64), live.size);
        live.mu.unlock(std.testing.io);
    }

    // Subcase E: `getIdentifiedReadOnly` never writes `meta/<rel>.pieces` (trailer-less or corrupt).
    {
        var mb: [c.PATH_MAX]u8 = undefined;
        const mp = try st.cacheMetaPath(&mb, "ro-legacy.bin");
        var bf = try piece.Bitfield.init(gpa, 1);
        defer bf.deinit(gpa);
        bf.set(0);
        var blob_buf: [64]u8 = undefined;
        const blob = try bf.encodeTo(16, 16, &blob_buf);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(mp, blob));
        var st0: c.struct_stat = undefined;
        try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &st0));

        const id = OriginId{ .mtime_sec = 55, .mtime_nsec = 0, .ino = 777, .known = true };
        const f = try st.getIdentifiedReadOnly("ro-legacy.bin", 16, id, 1_000);
        defer st.releaseFile(f);
        try std.testing.expect(st.hasPiece(f, 0, 1_000));
        var st1: c.struct_stat = undefined;
        try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp, &st1));
        try std.testing.expectEqual(st0.st_ino, st1.st_ino);
        try std.testing.expectEqual(st0.st_size, st1.st_size);

        // Corrupt sidecar: getIdentifiedReadOnly leaves the file untouched.
        const mp2 = try st.cacheMetaPath(&mb, "ro-bad.bin");
        try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(mp2, "BAD!"));
        try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp2, &st0));
        const f2 = try st.getIdentifiedReadOnly("ro-bad.bin", 16, id, 1_000);
        defer st.releaseFile(f2);
        try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(mp2, &st1));
        try std.testing.expectEqual(st0.st_ino, st1.st_ino);
        try std.testing.expectEqual(st0.st_size, st1.st_size);
    }
}

test "getIdentifiedInner fails fast past rebuilds_max discarded builds" {
    // Pin `rebuilds_max` livelock bound: `(rebuilds_max + 1)`th discard fails `error.Contended`;
    // uncontended hits never consume the discard budget.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-rebuild");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-rebuild");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Single-threaded pin of `rebuilds_max` value and one-pass uncontended `get()`
    // (concurrent discards are exercised by the forget-racing test).
    const f = try st.get("rebuild.bin", 16, 1_000);
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u64, 16), f.size);
    try std.testing.expectEqual(@as(u32, 100000), Store.rebuilds_max);
}

test "raced_attempts_max bounds every guarded re-stat loop" {
    // Pin `raced_attempts_max == 4` (1 try + 3 re-stats, shared by `fuse_fs.zig`/`peer.zig`)
    // and its ordering strictly below `rebuilds_max`.
    try std.testing.expectEqual(@as(u32, 4), Store.raced_attempts_max);
    try std.testing.expect(Store.raced_attempts_max < Store.rebuilds_max);
}

test "getIdentifiedGuarded and reconcile prevent stale-stat rollback and zombie resurrection" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-guard-get");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-guard-get");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    // Interleaving A1: concurrent append 16..32 -> `getIdentifiedGuarded(16, id0)` returns `.raced`, keeps size 32.
    {
        const id0 = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 100, .known = true };
        const id1 = OriginId{ .mtime_sec = 20, .mtime_nsec = 0, .ino = 100, .known = true };
        const f = try st.getIdentified("grow-race.bin", 16, id0, 1_000);
        defer st.releaseFile(f);
        const reader_base = st.snapshotWriteBase("grow-race.bin");
        defer if (reader_base.file) |bf| st.releaseFile(bf);

        const wbase = st.snapshotWriteBase("grow-race.bin");
        defer if (wbase.file) |bf| st.releaseFile(bf);
        const p16: [16]u8 = @splat('G');
        st.applyWriteThrough(wbase, "grow-race.bin", 32, 32, 16, &p16, id1, 1_000);

        const res = try st.getIdentifiedGuarded(reader_base, "grow-race.bin", 16, id0, 1_000);
        try std.testing.expectEqual(Store.GuardedEntry.raced, res);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 32), f.size);
        try std.testing.expect(OriginId.eql(id1, f.origin_id));
        f.mu.unlock(std.testing.io);
    }

    // Interleaving A2: unlink+recreate (ino 200, 64B) -> stale base (ino 100, 16B) returns `.raced`, keeps 64B entry.
    {
        const id0 = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 100, .known = true };
        const id_new = OriginId{ .mtime_sec = 20, .mtime_nsec = 0, .ino = 200, .known = true };
        const f1 = try st.getIdentified("recreate.bin", 16, id0, 1_000);
        defer st.releaseFile(f1);
        const reader_base = st.snapshotWriteBase("recreate.bin");
        defer if (reader_base.file) |bf| st.releaseFile(bf);

        st.forget("recreate.bin");
        const f2 = try st.getIdentified("recreate.bin", 64, id_new, 1_000);
        defer st.releaseFile(f2);

        const res = try st.getIdentifiedGuarded(reader_base, "recreate.bin", 16, id0, 1_000);
        try std.testing.expectEqual(Store.GuardedEntry.raced, res);
        f2.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 64), f2.size);
        try std.testing.expect(OriginId.eql(id_new, f2.origin_id));
        f2.mu.unlock(std.testing.io);
    }

    // Interleaving B: cold `base` (`file == null`) + `forget` -> `.raced`, inserts no zombie.
    {
        const id0 = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 300, .known = true };
        const reader_base = st.snapshotWriteBase("unlinked.bin");
        st.forget("unlinked.bin");
        const res = try st.getIdentifiedGuarded(reader_base, "unlinked.bin", 32, id0, 1_000);
        try std.testing.expectEqual(Store.GuardedEntry.raced, res);
        try std.testing.expect(st.lookupRef("unlinked.bin") == null);
    }

    // Lagging NFS stat (older same-ino mtime) must not roll back `size`/`origin_id` even on `getIdentified`.
    {
        const id_old = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 400, .known = true };
        const id_new = OriginId{ .mtime_sec = 20, .mtime_nsec = 0, .ino = 400, .known = true };
        const f = try st.getIdentified("lag.bin", 32, id_new, 1_000);
        defer st.releaseFile(f);
        const f2 = try st.getIdentified("lag.bin", 16, id_old, 1_000);
        defer st.releaseFile(f2);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 32), f.size);
        try std.testing.expect(OriginId.eql(id_new, f.origin_id));
        f.mu.unlock(std.testing.io);
    }

    // Legacy trailer-less marked sidecar loaded via `getIdentifiedGuarded` persists adopted `OriginId`.
    {
        var mb: [c.PATH_MAX]u8 = undefined;
        const mp = try st.cacheMetaPath(&mb, "legacy-guarded.bin");
        var bf = try piece.Bitfield.init(gpa, 1);
        defer bf.deinit(gpa);
        bf.set(0);
        var bbuf: [64]u8 = undefined;
        const blob = try bf.encodeTo(16, 16, &bbuf);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFileOwnerOnly(mp, blob));

        const id = OriginId{ .mtime_sec = 77, .mtime_nsec = 0, .ino = 500, .known = true };
        const base = st.snapshotWriteBase("legacy-guarded.bin");
        const res = try st.getIdentifiedGuarded(base, "legacy-guarded.bin", 16, id, 1_000);
        const f = switch (res) {
            .entry => |e| e,
            .raced => return error.TestUnexpectedResult,
        };
        defer st.releaseFile(f);

        var loaded = try st.loadBits("legacy-guarded.bin", 16, id);
        defer loaded.bits.deinit(gpa);
        try std.testing.expect(!loaded.discarded);
        try std.testing.expect(OriginId.eql(id, loaded.id));
        try std.testing.expect(loaded.bits.get(0));
    }

    // Sharded `purge_epochs` isolate unrelated cold paths from `forget` churn on other buckets.
    {
        const id = OriginId{ .mtime_sec = 88, .mtime_nsec = 0, .ino = 600, .known = true };
        const target = "isolated-cold-target.bin";
        const target_bucket = Store.purgeBucket(target);
        const base = st.snapshotWriteBase(target);
        var n: u32 = 0;
        var nb: [32]u8 = undefined;
        while (n < 16) : (n += 1) {
            const other = try std.mem.print(&nb, "churn-{d}.bin", .{n});
            if (Store.purgeBucket(other) != target_bucket) st.forget(other);
        }
        const res = try st.getIdentifiedGuarded(base, target, 16, id, 1_000);
        const f = switch (res) {
            .entry => |e| e,
            .raced => return error.TestUnexpectedResult,
        };
        st.releaseFile(f);
    }
}
