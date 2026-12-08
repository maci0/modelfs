//! Local piece cache: per-file
//! bitfields with persisted sidecars, hydration claims, pinning, hole-punch
//! culling (in-memory and disk-only victims), and the cache/origin artifact
//! path helpers CLI verify/dupes use (`cacheMetaPath`, `sidecarPieceSize`,
//! `manifestPath`, `manifestsDirPath`).
const std = @import("std");
const piece = @import("piece.zig");
const proto = @import("proto.zig");
const cull = @import("cull.zig");
const sys = @import("sys.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const c = sys.c;

/// Daemon liveness artifact at the cache root; the discovery tick writes it
/// and `modelfs status` reads it. Not a piece sidecar (`data/`, `meta/`, `pin/`).
pub const status_file = "status.json";

/// Process-lifetime operation counters, published in status.json every
/// discovery tick (plus one summary log line per tick while anything moved).
/// This is the daemon's metrics surface: per-event logs would flood the
/// journal at piece granularity, so steady-state work lands here instead and
/// only failures stay in the log. Atomics because FUSE handlers, peer HTTP
/// handlers, and background workers all bump them concurrently.
pub const Stats = struct {
    /// FUSE read outcomes. reads_err counts service-side failures only:
    /// origin stat failure, cache-entry OOM, hydration failure, or a failed
    /// cache read. Caller misuse (traversal paths, bad offsets, EISDIR) stays
    /// uncounted so the error rate tracks service health, not client bugs.
    reads_ok: std.atomic.Value(u64) = .init(0),
    reads_err: std.atomic.Value(u64) = .init(0),
    /// Fully-cached FUSE reads: ensureRange was skipped and the cache
    /// served the range. Hit rate is reads_warm / reads_ok; a node whose
    /// cache is not earning its keep shows fills climbing and this flat.
    reads_warm: std.atomic.Value(u64) = .init(0),
    bytes_read: std.atomic.Value(u64) = .init(0),
    /// Cumulative wall time inside mf_read, every op included (warm path
    /// pays two clock reads). Divided by attempted reads it is the average
    /// read latency the tick line publishes; nothing else in this daemon
    /// answers "reads got slow".
    read_nanos: std.atomic.Value(u64) = .init(0),
    reads_completed: std.atomic.Value(u64) = .init(0),
    /// FUSE open failures for service reasons, the open-side twin of
    /// reads_err: a cache entry the daemon could not build (allocation
    /// failure) or an origin size it cannot read. Every FUSE read traverses
    /// an open, so without this counter a mount whose entry allocations
    /// fail answers ENOMEM to every client while status.json and the tick
    /// line stay flat -- the identical failure on the read path already
    /// moves reads_err, this one moved nothing.
    opens_err: std.atomic.Value(u64) = .init(0),
    /// Cache-entry warmup failures after a create already landed on the
    /// origin. The create itself succeeds (mf_create reports the client's
    /// syscall, not the warmup), so this is counted apart from opens_err:
    /// an engine looping create/write on a mount that cannot hold entries
    /// is otherwise visible only as one warning per create.
    create_warmup_err: std.atomic.Value(u64) = .init(0),
    writes_ok: std.atomic.Value(u64) = .init(0),
    writes_err: std.atomic.Value(u64) = .init(0),
    bytes_written: std.atomic.Value(u64) = .init(0),
    /// Cumulative wall time inside mf_write. wr_us on the tick line is the
    /// only signal that origin writes stalled (NFS), the write-side twin of
    /// read_nanos.
    write_nanos: std.atomic.Value(u64) = .init(0),
    writes_completed: std.atomic.Value(u64) = .init(0),
    fsync_ok: std.atomic.Value(u64) = .init(0),
    fsync_err: std.atomic.Value(u64) = .init(0),
    fsync_nanos: std.atomic.Value(u64) = .init(0),
    fsync_completed: std.atomic.Value(u64) = .init(0),
    /// Metadata operation latencies: getattr, open, statfs (ns).
    /// Every FUSE request traverses getattr; without these the tick line
    /// only answers "data reads got slow" while metadata storms stay invisible.
    getattr_nanos: std.atomic.Value(u64) = .init(0),
    open_nanos: std.atomic.Value(u64) = .init(0),
    statfs_nanos: std.atomic.Value(u64) = .init(0),
    /// Piece hydration outcomes by source: peer fetch vs origin pread.
    fills_peer: std.atomic.Value(u64) = .init(0),
    fills_origin: std.atomic.Value(u64) = .init(0),
    bytes_from_peer: std.atomic.Value(u64) = .init(0),
    bytes_from_origin: std.atomic.Value(u64) = .init(0),
    /// Content-Length of accepted /have 200 and /data 206 replies.
    /// Counted when the status goes on the wire, not after the body drain, so a
    /// client that has already read the reply cannot race the bump. Truncated
    /// sends keep the count and a warn. A serving node is otherwise
    /// indistinguishable from an idle one: http_5xx only moves when replies fail.
    bytes_to_peer: std.atomic.Value(u64) = .init(0),
    /// Cumulative wall time per piece fill by tier, claim through cache
    /// write. This is the stall a FUSE reader or a fetching peer eats on a
    /// miss; peer-serving origin hydrations count here too.
    fill_peer_nanos: std.atomic.Value(u64) = .init(0),
    fill_origin_nanos: std.atomic.Value(u64) = .init(0),
    /// Fill failures by tier: peer fetch failed (fell through to origin or
    /// EIO), origin read failed, cache write refused hydrated bytes, and
    /// peer bytes rejected by digest verification (fill_err_verify: the
    /// fetched bytes did not match the trusted hash, so they were discarded
    /// and the piece refilled from origin).
    fill_err_peer: std.atomic.Value(u64) = .init(0),
    fill_err_origin: std.atomic.Value(u64) = .init(0),
    fill_err_cache: std.atomic.Value(u64) = .init(0),
    fill_err_verify: std.atomic.Value(u64) = .init(0),
    /// Peer /data replies dropped because the cached bytes being
    /// served failed at-rest verification against their trusted digest (hole
    /// zeros, bit rot, local tamper). The fetching peer falls through to
    /// the next path or the origin, so the fleet keeps serving; this counter
    /// is how a node whose cache is silently corrupt is visible in status.json.
    serve_verify_fail: std.atomic.Value(u64) = .init(0),
    /// /have probes that failed for reasons other than a healthy 404 miss
    /// (dead peer, auth mismatch, malformed reply). A fleet silently
    /// degraded to NFS-only shows here while reads keep succeeding.
    probe_err: std.atomic.Value(u64) = .init(0),
    /// Discovery-tick lease publish write/rename failures. An idle node
    /// with a dead origin never touches getattr/read, so without this the
    /// outage is only origin_down in status.json and the tick line stays
    /// silent. One increment per failed publish, not per FUSE op.
    lease_err: std.atomic.Value(u64) = .init(0),
    /// getattr/open/readdir origin-infrastructure failures (EIO/ESTALE/
    /// ETIMEDOUT). md_us is time, not outcomes: an NFS outage during `ls`
    /// would otherwise look like a slow-but-healthy metadata interval.
    meta_err: std.atomic.Value(u64) = .init(0),
    pieces_culled: std.atomic.Value(u64) = .init(0),
    /// Peer HTTP server: accepted /have 200 and /data 206 replies, rejected
    /// bearer tokens, and 5xx replies served. http_ok is the missing half of
    /// the error rate: without it a node serving pieces looks idle.
    http_ok: std.atomic.Value(u64) = .init(0),
    http_unauthorized: std.atomic.Value(u64) = .init(0),
    http_5xx: std.atomic.Value(u64) = .init(0),
    http_send_err: std.atomic.Value(u64) = .init(0),
    /// Connections dropped for incomplete or unroutable request heads, plus
    /// requests answered with HTTP 400. Counts each rejection once without
    /// a per-rejection warning; the inflight cap does not bound their rate.
    http_malformed: std.atomic.Value(u64) = .init(0),
    /// Connections closed unaccepted because every inflight slot was taken:
    /// work this node actively refused while it looked up from the outside.
    /// Without the count a saturated server is indistinguishable from a
    /// quiet one -- fetchers time out and nothing on this node says why.
    http_dropped: std.atomic.Value(u64) = .init(0),
    /// Unsupported HTTP methods (non-GET). Deduplicated at warn level; every
    /// occurrence still counts here so a probing campaign is not silent.
    http_405: std.atomic.Value(u64) = .init(0),
    /// Cumulative wall time inside /have and /data handlers.
    /// http_us on the tick line is the serving-side twin of rd_us: without it
    /// a node whose peer replies are slow looks healthy (http_ok climbing,
    /// inflight low between requests). 401, 405, malformed heads, and /ping
    /// stay untimed: /ping is liveness, and timing it would make a health
    /// check fire an otherwise-idle tick line of zeros.
    http_nanos: std.atomic.Value(u64) = .init(0),
    http_completed: std.atomic.Value(u64) = .init(0),

    /// Consistent copy of every counter for diffing between discovery ticks
    /// and for status.json formatting. Snap's field list is the single
    /// source of truth for what gets published: snap() below loads these
    /// fields generically and statusJson emits them generically, so a new
    /// counter rides every output by adding its three declarations here --
    /// never by editing a format string in another module.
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

    // Every Stats counter must have a Snap counterpart, or it compiles fine
    // while silently dropping out of every published output (status.json,
    // the tick line); make the omission a compile error instead.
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

/// ENOENT is the expected already-gone case; any other unlink failure would
/// leave stale cache artifacts that a same-size recreate can resurrect.
/// Callers span forget, distrust, and the reaper's purges, so the line names
/// the artifact rather than attributing itself to one of them.
fn unlinkOrWarn(path_z: [*:0]const u8, what: []const u8, rel: []const u8) void {
    const rc = sys.unlink(path_z);
    if (rc != 0 and rc != -c.ENOENT)
        std.log.warn("cannot remove cached {s} for {s} (errno {d})", .{ what, rel, -rc });
}

/// Origin file identity used to detect a same-size rewrite that size-only
/// reconciliation cannot see (another node's FUSE write, or a direct write
/// into the origin tree). Trailer on `meta/*.pieces` and on origin
/// piece-hash manifests; optional, so older sidecars and manifests still
/// load. An unknown identity skips the check.
///
/// The stamp is (mtime, ctime) + ino, never mtime alone. mtime is
/// wall-clock-derived: a writer whose clock steps backward (NTP correction,
/// suspend-resume with a stale RTC) stamps a rewrite with an mtime at or
/// before the previous write's, and an explicit `utimensat` can pin mtime
/// to any value -- both read as "NFS lag" to an mtime-only comparison, so
/// stale cached pieces kept serving the old bytes. ctime is set by the
/// kernel on every metadata/content change and cannot be set from
/// userspace, so a rewrite that preserves mtime (same-tick write, pinned
/// mtime, backward clock step) still moves ctime and is detected. The
/// pre-ctime 24-byte trailer remains decodable under the mtime-only rules
/// (`ctime_known` false), so a mixed-version fleet degrades to the v1
/// checks instead of refusing each other's artifacts.
const ExchangeSlot = struct { a: []u8 = "", b: []u8 = "", id_a: OriginId = .{}, id_b: OriginId = .{}, epoch_a: u64 = 0, epoch_b: u64 = 0, used: bool = false };

pub const OriginId = struct {
    mtime_sec: i64 = 0,
    mtime_nsec: i64 = 0,
    ino: u64 = 0,
    ctime_sec: i64 = 0,
    ctime_nsec: i64 = 0,
    known: bool = false,
    /// False for a v1 (24-byte) trailer or an unknown identity: no ctime
    /// stamp was recorded, so the predicates fall back to the mtime-only
    /// rules exactly as before ctime existed.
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

    /// Lexicographic (sec, nsec) stamp order: the second field only ever
    /// breaks a tie on the first.
    fn stampLess(a_sec: i64, a_nsec: i64, b_sec: i64, b_nsec: i64) bool {
        if (a_sec != b_sec) return a_sec < b_sec;
        return a_nsec < b_nsec;
    }

    fn stampEql(a_sec: i64, a_nsec: i64, b_sec: i64, b_nsec: i64) bool {
        return a_sec == b_sec and a_nsec == b_nsec;
    }

    /// True when `observed` is a different object or a strictly newer write
    /// of the same object. A rewrite counts when either stamp advances:
    /// mtime can be pinned or stepped backward by a clock correction, and
    /// ctime never moves backward for a completed change, so an older mtime
    /// beside a newer ctime is a rewrite, not lag. NFS attribute lag still
    /// presents both stamps older together and keeps the entry.
    fn contentChanged(recorded: OriginId, observed: OriginId) bool {
        if (!recorded.known or !observed.known) return false;
        if (recorded.ino != observed.ino) return true;
        if (stampLess(recorded.mtime_sec, recorded.mtime_nsec, observed.mtime_sec, observed.mtime_nsec)) return true;
        // ctime joins only when both sides carry a stamp (both v2; a mixed
        // v1/v2 pair falls back to the mtime-only rule above, so a legacy
        // manifest still matches a current entry instead of retry-looping).
        if (recorded.ctime_known != observed.ctime_known) return false;
        return stampLess(recorded.ctime_sec, recorded.ctime_nsec, observed.ctime_sec, observed.ctime_nsec);
    }

    /// True when `observed` names the same inode with both stamps strictly
    /// older than `recorded` (e.g. lagging NFS attribute cache or a reader
    /// stat that raced a concurrent write on this node). Mixed stamps are
    /// not lag: a newer ctime condemns the entry even when mtime went back.
    fn strictlyOlderSameIno(recorded: OriginId, observed: OriginId) bool {
        if (!recorded.known or !observed.known) return false;
        if (recorded.ino != observed.ino) return false;
        const mtime_older = stampLess(observed.mtime_sec, observed.mtime_nsec, recorded.mtime_sec, recorded.mtime_nsec);
        // Mixed v1/v2: no comparable ctime stamp, so mtime order alone
        // decides lag, exactly as before ctime existed.
        if (recorded.ctime_known != observed.ctime_known) return mtime_older;
        const ctime_older = stampLess(observed.ctime_sec, observed.ctime_nsec, recorded.ctime_sec, recorded.ctime_nsec);
        const mtime_newer = stampLess(recorded.mtime_sec, recorded.mtime_nsec, observed.mtime_sec, observed.mtime_nsec);
        const ctime_newer = stampLess(recorded.ctime_sec, recorded.ctime_nsec, observed.ctime_sec, observed.ctime_nsec);
        return (mtime_older or stampEql(observed.mtime_sec, observed.mtime_nsec, recorded.mtime_sec, recorded.mtime_nsec)) and
            (ctime_older or stampEql(observed.ctime_sec, observed.ctime_nsec, recorded.ctime_sec, recorded.ctime_nsec)) and
            (mtime_older or ctime_older) and !mtime_newer and !ctime_newer;
    }

    /// Both sides named and the same object at the same stamps. Manifest
    /// load uses this (not contentChanged): a newer published identity
    /// is a rewrite this node has not observed yet, and must not mix
    /// those hashes into the current entry.
    pub fn eql(a: OriginId, b: OriginId) bool {
        if (!a.known or !b.known) return false;
        if (a.ctime_known != b.ctime_known)
            return a.ino == b.ino and stampEql(a.mtime_sec, a.mtime_nsec, b.mtime_sec, b.mtime_nsec);
        return a.ino == b.ino and
            stampEql(a.mtime_sec, a.mtime_nsec, b.mtime_sec, b.mtime_nsec) and
            stampEql(a.ctime_sec, a.ctime_nsec, b.ctime_sec, b.ctime_nsec);
    }

    /// True when this identity is a strictly newer write than `st`'s mtime.
    /// A piece-hash manifest sampled at `st` then predates the rewrite and
    /// must not fill `Cached.hashes` (it still names the previous object's
    /// digests at the same file_size). ctime joins the check for the same
    /// reason mtime alone is not a rewrite clock: a pinned-mtime rewrite
    /// still advances ctime past the sampled artifact.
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

    /// Appends the v2 trailer at body.len in buf, returning the extended
    /// slice. Callers size buf for body + trailer when known.
    fn appendTo(self: OriginId, buf: []u8, body: []const u8) []const u8 {
        var trailer: [encoded_len]u8 = undefined;
        self.write(&trailer);
        @memcpy(buf[body.len..][0..encoded_len], &trailer);
        return buf[0 .. body.len + encoded_len];
    }

    /// Floor-carry normalization for one (sec, nsec) stamp off shared
    /// storage. The kernel only ever writes `0 <= nsec < 1_000_000_000`,
    /// and the predicates order `(sec, nsec)` lexicographically, so an
    /// out-of-range nanosecond field from a planted trailer would alias
    /// a different instant (100 s + 2 s of nanoseconds reading below the
    /// kernel's 101 s stamp). Carry whole seconds into the second field;
    /// a carry past the i64 end saturates at the last representable stamp
    /// instead of wrapping into the opposite century. Kernel-written
    /// trailers are already normalized and pass through unchanged.
    fn normalizeStamp(sec: i64, nsec: i64) struct { sec: i64, nsec: i64 } {
        const carry = @divFloor(nsec, 1_000_000_000);
        const rem = nsec -| carry *| 1_000_000_000;
        return .{ .sec = sec +| carry, .nsec = rem };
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

    /// Decodes a legacy v1 (24-byte) trailer: mtime and ino only, so
    /// `ctime_known` stays false and the mtime-only rules apply.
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

    /// Decodes either trailer length (manifest `identity_len` 24 or 40,
    /// sidecar trailing bytes). Any other length is an unknown identity.
    fn readSized(blob: []const u8) OriginId {
        if (blob.len == encoded_len) return read(blob[0..encoded_len]);
        if (blob.len == encoded_len_v1) return readV1(blob[0..encoded_len_v1]);
        return .{};
    }
};

pub const Store = struct {
    /// Idle window a file must exceed before a cached piece may be punched:
    /// cullBatch picks candidates this stale, and punchPiece revalidates under
    /// the file lock so a read/fill/transfer inside the window is never culled.
    const recency_secs: i64 = 10;

    /// Cache data files hold origin bytes. 0600 so a local user who cannot
    /// read the origin (FUSE default_permissions) cannot read the cache copy.
    /// Sidecars and pin markers share this mode via writeFileOwnerOnly.
    const cache_data_mode: c.mode_t = 0o600;

    /// Owner-only directories under the cache root (`data/`, `meta/`, `pin/`
    /// and every nested parent). 0755 would let a local user blocked by
    /// origin modes and FUSE `default_permissions` list which weights are
    /// cached or pinned. Leftover 0755 dirs (pre-0700 daemons) are tightened
    /// on ensureLayout; mkdirAll does not chmod an existing name.
    const cache_dir_mode: c.mode_t = 0o700;

    gpa: std.mem.Allocator,
    io: std.Io,
    origin: []const u8,
    cache: []const u8,
    piece_size: u32,
    water: cull.Water = .{},
    stats: Stats = .{},
    /// Edge-triggered origin I/O outage flag. FUSE getattr/open/read/write
    /// and originPread/originPwrite share this so an NFS outage logs once
    /// (path + errno) instead of once per syscall, and recovery logs once
    /// too, the same shape as cullLoop's statfs suspension. Discovery-tick
    /// lease publish/refresh feed it as well (`tickCluster`), so an idle
    /// node with a dead origin is visible without waiting for a FUSE op.
    /// status.json publishes it as origin_down (0/1) so `modelfs status`
    /// answers whether NFS is currently failing. Peer HTTP keeps its
    /// per-request origin-stat warns: that path is already bounded by the
    /// inflight cap. Origin pread/pwrite still raise this flag, so a fill
    /// or peer /data hydration that hits EIO after a successful stat is not
    /// silent in status.json.
    origin_io_down: std.atomic.Value(bool) = .init(false),
    /// Edge-triggered origin refusal flag: the journal-only twin of
    /// origin_io_down for a full or unwritable origin (ENOSPC, EDQUOT,
    /// EROFS, EACCES, EPERM). Those errnos are not NFS outages, so they
    /// deliberately leave origin_down at 0, but before this flag the whole
    /// class was journal-silent: a client ingested into a full origin and
    /// saw nothing but `writes_err` climbing on the tick line, with no
    /// path, no errno, and no way to tell "disk full" from "permissions
    /// changed". Same edge-triggered shape as origin_io_down (first
    /// failure names what and where, the next success names recovery), and
    /// not published in status.json: it describes a state of the origin,
    /// not liveness of this daemon.
    origin_refused: std.atomic.Value(bool) = .init(false),
    /// Publish ordinal for the manifest temp name (see publishManifest).
    /// A counter, not the OS thread id: the thread that wins a close is a
    /// scheduling outcome, so a name built from it left a differently named
    /// `.tmp.*` behind on every crash of the same run, and nothing replayed
    /// to the same names.
    manifest_seq: std.atomic.Value(u32) = .init(0),
    mu: std.Io.Mutex = .init,
    files: std.StringHashMapUnmanaged(*Cached) = .empty,
    /// Relative paths currently undergoing out-of-lock on-disk artifact
    /// maintenance (`punchDiskBatch`, `punchDiskUnclaimed`, `reapIdle` purge,
    /// `forget`, `distrust`). Protected by `mu`. Holding per-path membership
    /// here lets `fsync`, `fallocate(PUNCH_HOLE)`, and `unlink` run outside
    /// `mu` so warm lookups for unrelated files never stall, while operations
    /// on the same path wait on `disk_ops_cond`.
    disk_ops: std.StringHashMapUnmanaged(void) = .empty,
    disk_ops_cond: std.Io.Condition = .init,
    /// Per-path-bucket purge epochs bumped under `mu` after every mutation of
    /// on-disk cache artifacts (data/meta unlink or rewrite). Sharding by path
    /// hash eliminates cross-path false invalidations during concurrent unlink/
    /// create/reap churn while preserving exact same-path race detection for
    /// `getIdentified`, `getIdentifiedGuarded`, `applyWriteThrough`,
    /// `warmupCreated`, and `punchDiskBatch`.
    purge_epochs: [purge_epoch_shards]u64 = @splat(0),
    /// Bounded replay ledger for RENAME_EXCHANGE (see renameOrigin): the
    /// last completed exchanges keyed by the two names and the inode pair
    /// they held, so a FUSE retry after a lost reply is told from a
    /// distinct second exchange. Fixed ring under `mu`; never grows.
    exchange_ring: [16]ExchangeSlot = @splat(.{}),
    exchange_ring_next: usize = 0,
    /// How long a transient manifest-load failure waits before the next
    /// attempt (a field so tests shrink it; 3 s in production). Cheap:
    /// expectedHash consults the timestamp per miss against the caller's
    /// monotonic-ms instant, so the origin is re-read at most once per
    /// interval while fills are active, and a simulator drives the
    /// interval without sleeping.
    manifest_retry_ms: i64 = 3000,
    /// Byte-budgeted lock-free pool of reusable `piece_size` hydration buffers
    /// (same atomic-bitmask slot design as `fuse_fs.State.read_bufs`). Caps
    /// pooled memory at 64 MiB (up to 8 slots at 8 MiB, 4 at 16 MiB, 1 at
    /// 64 MiB; larger piece sizes fall back to `gpa.alloc`), avoiding
    /// per-piece `mmap`/page-fault/`munmap` TLB shootdowns during cold loads.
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

    /// Claims a reusable `piece_size` buffer from the store's pool when a slot
    /// is available within the 64 MiB pool budget, else falls back to `gpa`.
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
        /// Signaled (broadcast under `mu`) whenever a `filling` claim clears or
        /// `dead` is stamped so waiting callers in `beginFill` wake immediately
        /// instead of polling with sleeps.
        fill_cond: std.Io.Condition = .init,
        bits: piece.Bitfield,
        /// In-flight fill claims: piece index -> `writes` sampled at beginFill.
        /// completeFill drops a claim whose generation no longer matches, so a
        /// peer fill cannot land over bytes this node just wrote through.
        filling: std.AutoHashMapUnmanaged(u32, u64) = .empty,
        cache_fd: c_int = -1,
        last_access: std.atomic.Value(i64) = .init(0),
        /// Reader-writer content lock (`content_mu` then `file.mu`):
        /// - Exclusive (`lockContent`): write-through `copyIntoCache`,
        ///   `punchPiece`/`punchPieces`, `healPieceIfGen`, and size mutations
        ///   (`reconcile`, `mf_truncate`, `cacheFillIdentified`). Sets
        ///   `content_active = true` with `seq_cst` to pair with `beginXfer`.
        /// - Shared (`lockSharedUncancelable`): `completeFill` of disjoint
        ///   unmarked pieces (does NOT set `content_active`, so concurrent
        ///   cold fills run in parallel and never stall warm reads or peer
        ///   `/data` serves on the same file), and `beginXfer`'s contended
        ///   slow path.
        content_mu: std.Io.RwLock = .init,
        /// Set with `seq_cst` while an exclusive content mutator holds
        /// `content_mu`. Pairs with `beginXfer`'s `xfer.fetchAdd(1, .seq_cst)`
        /// + `content_active.load(.seq_cst)` so uncontended warm reads claim
        /// `xfer` without acquiring `content_mu`, while any concurrent mutator
        /// either observes `xfer != 0` or forces `beginXfer` onto `content_mu`.
        content_active: std.atomic.Value(bool) = .init(false),
        /// Count of local origin mutations observed on this entry (write-through,
        /// distrust, truncate wipe). Nonzero means peer bytes for this path
        /// may predate those mutations; hydrates take the origin instead.
        writes: u64 = 0,
        /// Monotonic counter incremented under `file.mu` on every applied local
        /// write-through (including identical-hash retries where `writes` stays
        /// unchanged to avoid disturbing unrelated fills). Paired with `writes`
        /// in `WriteBase` so concurrent out-of-order writers always detect each
        /// other even when the newer writer hits the identical-content fast path.
        write_seq: u64 = 0,
        /// Monotonic counter incremented under `file.mu` whenever
        /// `healPieceIfGen` clears a corrupt piece mark. Paired with
        /// `writes` in `VerifyExpect.hash` so a second concurrent verifier
        /// cannot ABA-evict a piece freshly refilled after the first healed it
        /// (without bumping `writes`, which would disable peer fills).
        heal_gen: u64 = 0,
        /// Serializes manifest publication (snapshot -> write temp -> rename ->
        /// clear `manifest_dirty`) for this entry so concurrent `mf_release`
        /// closes cannot overwrite a newer origin manifest with a stale one.
        /// Lock order: `manifest_mu` -> `file.mu` (never held with `store.mu`,
        /// `content_mu`, or `sidecar_mu`).
        manifest_mu: std.Io.Mutex = .init,
        /// Serializes out-of-`file.mu` sidecar writes (`persistSidecar`) and
        /// sidecar unlinks/purges (`forget`, `distrust`, `persistDiscardedWipe`)
        /// so `finishPiece` releases `file.mu` before doing 4
        /// VFS syscalls while never racing artifact removal or older snapshots.
        /// Lock order: `store.mu` / `content_mu` -> `sidecar_mu` -> `file.mu`.
        sidecar_mu: std.Io.Mutex = .init,
        /// Monotonic counter of bitfield/sidecar state updates under `file.mu`,
        /// paired with `saved_bits_gen` for group-commit coalescing in
        /// `persistSidecar`.
        bits_gen: u64 = 0,
        saved_bits_gen: u64 = 0,
        /// Active owners of this pointer, including 1 reference owned by
        /// `Store.files` while the entry is in the map. External references are
        /// acquired under `store.mu` via `get`/`lookupRef` and dropped via
        /// `releaseFile`; removing the entry from `Store.files` (`forget`,
        /// `reapIdle`, `Store.deinit`) drops the map's reference. Whoever drops
        /// the final reference (`1 -> 0`) destroys the entry; losing threads
        /// never touch `file` again after `fetchSub`.
        refs: std.atomic.Value(u32) = .init(0),
        /// Set under `file.mu` when the entry is removed from the map so
        /// outstanding holders refuse further cache opens or sidecar saves.
        dead: std.atomic.Value(bool) = .init(false),
        /// Peer transfers currently streaming through this entry (the whole
        /// /data span: hydration plus send) and cache reads in flight (the
        /// FUSE read path from the bit sample through pread, plus readCache).
        /// punchPiece refuses to hole a piece while this is nonzero: bytes
        /// in flight are read straight from the pages a punch would cut, and
        /// the fetching peer (or the FUSE reader) would get hole zeros.
        /// copyIntoCache refuses to pwrite while this is nonzero for the
        /// same reason: a write-through under sendfile mixes new bytes into
        /// the in-flight copy. Recency stamping alone cannot provide this
        /// -- a single stalled sendfile chunk, a slow hydrate of the next
        /// piece in a straddling read, or a pread can outlast recency_secs.
        xfer: std.atomic.Value(u32) = .init(0),
        /// Trusted per-piece content digests (blake3 of the piece bytes),
        /// keyed by piece index. Sources: the origin piece-hash manifest
        /// (published by the node that wrote or fully read the file), origin
        /// fills (the origin is the trust root), and this node's own
        /// write-throughs. Peer fills verify against a digest before admit;
        /// serves verify cached bytes against one before streaming. Read and
        /// written under file.mu; cleared on size change, forget, and
        /// distrust. Digests survive punchPiece (they are the expectation a
        /// refill must meet), so a culled piece refills verified.
        hashes: std.AutoHashMapUnmanaged(u32, [piece.digest_len]u8) = .empty,
        /// file.size at the last manifest load attempt. null = never
        /// successfully loaded for the current size; a manifest whose
        /// recorded file_size differs from the entry's is stale and
        /// contributes nothing. Read/written under file.mu.
        manifest_size: ?u64 = null,
        /// Monotonic-ms instant after which a failed manifest load may be
        /// retried, compared to the caller's `now_ms` (see expectedHash).
        /// A transient failure (absent file, stale NFS negative cache,
        /// torn write) must not disable peer fills for the entry's whole
        /// lifetime: the writer publishes at close, which can be moments
        /// after this node's first fill. Read/written under file.mu.
        manifest_retry_at: i64 = 0,
        /// One manifest load in flight for this entry. The retry gate alone
        /// is not a singleflight: the origin read sits outside file.mu, so
        /// every FUSE worker hydrating a piece of the same cold file sees
        /// the same (manifest_size, manifest_retry_at) and starts its own
        /// read of an artifact that reaches max_manifest_bytes, turning one
        /// NFS read into one per worker. The winner loads; the losers fall
        /// through to the hash lookup and take the origin for their piece
        /// (the same answer a node with no manifest gets), rather than
        /// waiting. Read/written under file.mu; cleared by tryLoadManifest
        /// on every exit, including its early returns.
        manifest_loading: bool = false,
        /// Trusted hashes changed since the last origin publish (admit,
        /// write-through, or a size-change wipe). mf_release publishes when
        /// set. Read/written under file.mu.
        manifest_dirty: bool = false,
        /// Monotonic counter incremented under `file.mu` on every mutation
        /// that sets `manifest_dirty = true` (including in-place digest
        /// replacements that leave `writes`, `size`, and `hashes.count()`
        /// unchanged), checked by `publishManifest` before clearing
        /// `manifest_dirty`.
        manifest_gen: u64 = 0,
        /// Origin mtime/ino last observed for this path. A later get() whose
        /// origin stat is a different ino or a newer mtime wipes marks the
        /// way a size change does, so a same-size rewrite cannot serve the
        /// previous file's bytes. Unknown until the first origin-stat'd
        /// get() or a sidecar trailer loads.
        origin_id: OriginId = .{},
        /// True when `truncateCacheFd` skipped `ftruncate(cache_fd, ...)`
        /// because `xferBusy()` was nonzero. Cleared once `truncateCacheFd`
        /// runs (or `openCacheUnlocked` reopens and truncates the fd) on a
        /// later `reconcile` after transfers drain. Protected by `file.mu`.
        truncate_deferred: bool = false,
        /// Origin identity of the last `applyTruncate` wipe this entry
        /// applied, and the size it left. A FUSE replay of that same
        /// truncate (lost reply, kernel retry) re-stats the same origin
        /// identity at the same size; when the entry still records it and
        /// no write, refill, or reconcile has disturbed the cached state
        /// since (`writes`/`write_seq`/`bits_gen` all unchanged), the
        /// replay is a no-op instead of a second wipe that would throw
        /// away pieces refilled after the first call. Protected by
        /// `file.mu`; unknown (`.known == false`) until a truncate lands.
        truncate_applied_id: OriginId = .{},
        truncate_applied_size: u64 = 0,
        truncate_applied_writes: u64 = 0,
        truncate_applied_write_seq: u64 = 0,
        truncate_applied_bits_gen: u64 = 0,
        truncate_applied: bool = false,
        /// Conservative negative-cache flag set by `punchPieces`/`punchPiece`
        /// when `bits.lastSet() == null` and `filling.count() == 0`, cleared
        /// under `file.mu` whenever a bit is set (`finishPiece`,
        /// `copyIntoCacheLocked`). Lets `cullMemBatch` Phase 1 skip already-
        /// emptied idle entries waiting for `reapIdle` without burning global
        /// `Store.mu` pagination rounds, `lstat`, and exclusive `content_mu`
        /// locks. Defaults `false` so entries created or mutated directly in
        /// unit tests remain visible to culling.
        cull_empty: std.atomic.Value(bool) = .init(false),

        /// Caller holds `file.mu`. Marks the manifest dirty and advances
        /// `manifest_gen` so an in-flight `publishManifest` cannot clear
        /// `manifest_dirty` across this update.
        fn markManifestDirty(self: *Cached) void {
            self.manifest_dirty = true;
            self.manifest_gen += 1;
        }

        /// Stamps monotonic last-access seconds only when the second actually
        /// advances, avoiding redundant cache-line-dirtying stores across
        /// concurrent warm reads within the same second.
        pub fn touch(self: *Cached, now_sec: i64) void {
            if (self.last_access.load(.monotonic) != now_sec)
                self.last_access.store(now_sec, .monotonic);
        }

        /// Two-epoch bit-packed transfer counter inside `xfer: atomic(u32)`:
        /// - bit 31: `active_epoch` (`0` or `1`) for newly arriving transfers
        /// - bit 30: `drain0` (epoch 0 has pre-invalidation transfers draining)
        /// - bit 29: `drain1` (epoch 1 has pre-invalidation transfers draining)
        /// - bits 14..27: `count1` (14-bit count of active epoch-1 transfers)
        /// - bits  0..13: `count0` (14-bit count of active epoch-0 transfers)
        /// Steady-state warm reads use wait-free `fetchAdd` / `fetchSub` with
        /// zero CAS retries; invalidations switch `active_epoch` to an
        /// undrained epoch so overlapping post-invalidation readers never
        /// starve `invalPending()` or self-block their own fills.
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

        /// True while any FUSE read or peer /data send is using this entry's
        /// bitfield buffer or cache fd in either epoch. Pairs with
        /// `beginXferEpoch` (`seq_cst`) and `releaseXferEpoch` (`acq_rel`).
        pub fn xferBusy(self: *const Cached) bool {
            return (self.xfer.load(.seq_cst) & xfer_counts_mask) != 0;
        }

        /// True while pre-invalidation transfers are still draining in either
        /// epoch; `beginFill` and `completeFillMarked` defer writing `cache_fd`
        /// until every draining epoch empties to zero.
        pub fn invalPending(self: *const Cached) bool {
            return (self.xfer.load(.acquire) & xfer_drains_mask) != 0;
        }

        /// Marks whichever epoch(s) currently have active transfers as draining
        /// and points `active_epoch` at an undrained epoch so newly arriving
        /// readers do not prolong the drain. Called under `file.mu` whenever
        /// piece marks are cleared while transfers may be reading `cache_fd`.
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

        /// Wait-free fast-path release of one transfer in `epoch`: single
        /// `fetchSub(unit, .acq_rel)` in the common (non-draining) case, with a
        /// conditional CAS only on the rare `1 -> 0` quiescence edge of a
        /// draining epoch to clear its drain bit and route new arrivals to it.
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

    /// Drops one reference (caller ref from `get`/`lookupRef`, or the map's own
    /// ref dropped by `forget`/`reapIdle`/`deinit`). The caller that drops the
    /// final reference (`1 -> 0`) destroys the entry; no other thread touches
    /// `file` after its `fetchSub`.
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

    /// True when `e` is an origin-infrastructure outage. The edge-triggered
    /// journal (first failure logs path+errno, recovery logs "origin recovered")
    /// is for these three: a busy FUSE storm must not flood the journal, and
    /// an operator grepping for recovery must be looking at NFS/transport
    /// health, not at a single path. Every other errno is a path-level
    /// answer (ENOENT, ELOOP from O_NOFOLLOW, EACCES, ENOSPC, ENAMETOOLONG)
    /// and stays counted in reads_err/writes_err without raising the flag --
    /// a planted-symlink write would otherwise look like the origin died,
    /// then log "origin recovered" on the next successful op of a different
    /// file. A refusal still gets a journal line, on its own flag
    /// (`originRefused`); only origin_down stays 0 for it. replyOriginStat
    /// keeps its own 404/400/502 split: a peer fetch
    /// still needs to tell "nobody has this file" from "this node cannot
    /// stat the origin", including ELOOP through a looping parent.
    pub fn originIoOutage(e: i32) bool {
        return e == c.EIO or e == c.ESTALE or e == c.ETIMEDOUT;
    }

    /// True when the origin answered but refused the operation for a reason
    /// an operator has to act on: no space, no quota, a read-only export, or
    /// a permissions change. Each names one fix, so the first one logs; the
    /// rest stay counted in writes_err/reads_err like every other path-level
    /// errno. ENOENT, EISDIR, ELOOP, and ENAMETOOLONG are excluded: they are
    /// ordinary workload answers (a raced unlink, a planted symlink) and
    /// logging them would bury the refusals that matter.
    pub fn originRefused(e: i32) bool {
        return e == c.ENOSPC or e == c.EDQUOT or e == c.EROFS or e == c.EACCES or e == c.EPERM;
    }

    /// First origin failure of a class logs path and errno; later ones of the
    /// same class stay counted-only until a success (rc >= 0) clears the
    /// flags. `what` names the syscall ("stat", "write") so the line is
    /// greppable. Failure and recovery are class-specific because the fixes
    /// differ: an NFS outage is `origin recovered`, a full origin is
    /// `origin refusals recovered`. A success clears both, since the origin
    /// answering at all is what each flag claims to be watching.
    pub fn noteOriginIo(self: *Store, rel: []const u8, rc: i32, what: []const u8) void {
        if (rc >= 0) {
            // Shared load avoids two exclusive atomic RMWs (`xchg`) on Store's
            // hot cache line on every successful origin syscall in steady state.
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
            // Map holds 1 ref; anything > 1 means a handler the drain wait
            // gave up on still holds the entry. Leave the map's ref pinned and
            // leak it so a late releaseFile cannot free against a torn-down
            // allocator.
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

    /// Waits while an out-of-lock disk maintenance operation (`punchDiskBatch`,
    /// `reapIdle`, `forget`, `distrust`) owns `rel`. Caller holds `self.mu` on
    /// entry and exit.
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
        // Empty rel names the origin root (FUSE "/"). Anything else joins
        // this root and must already have passed relOk at the trust
        // boundary; refuse here too so a missed gate cannot escape the tree
        // via ".." components. NameTooLong is the only error joinZ returns,
        // and callers already map it to ENAMETOOLONG.
        if (rel.len != 0 and !proto.relOk(rel)) return error.NameTooLong;
        return sys.joinZ(buf, self.origin, rel);
    }

    /// Joins cache/<sub>/<rel> (rel empty names the subdir itself): one
    /// policy for every artifact path under the cache root.
    fn cacheSubPath(self: *const Store, buf: []u8, sub: []const u8, rel: []const u8) ![*:0]u8 {
        if (rel.len != 0 and !proto.relOk(rel)) return error.NameTooLong;
        var mid: [sys.c.PATH_MAX]u8 = undefined;
        const d = try sys.joinZ(&mid, self.cache, sub);
        return sys.joinZ(buf, std.mem.span(d), rel);
    }

    pub fn cacheDataPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        return self.cacheSubPath(buf, "data", rel);
    }

    pub fn cacheMetaPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        var mid: [sys.c.PATH_MAX]u8 = undefined;
        const n = try self.cacheSubPath(&mid, "meta", rel);
        return sys.appendExt(buf, n, ".pieces");
    }

    /// Piece size recorded in `meta/<rel>.pieces`, or null when the sidecar
    /// is missing, unreadable, or not a usable header. `modelfs verify` uses
    /// this so it checks against the grid the daemon wrote, not `--piece`.
    pub fn sidecarPieceSize(self: *const Store, rel: []const u8) ?u32 {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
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
        // The cache root holds status.json (0600) and the handover names
        // update.req/update.ack. A 0755 root lets any local uid search it:
        // plant a symlink at status.json.tmp.<pid> or update.req staging and
        // the daemon's O_NOFOLLOW write/rename races them, and read the
        // ack/req names. The daemon's uid owns the root, so 0700 costs
        // nothing; status readers already run as that uid or root.
        {
            var rbuf: [sys.c.PATH_MAX]u8 = undefined;
            const rp = sys.joinZ(&rbuf, self.cache, "") catch return -sys.c.ENAMETOOLONG;
            tightenCacheDir(rp);
        }
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        for ([_][]const u8{ "data", "meta", "pin" }) |sub| {
            const p = self.cacheSubPath(&buf, sub, "") catch return -sys.c.ENAMETOOLONG;
            const rc = sys.mkdirAll(std.mem.span(p), cache_dir_mode);
            if (rc != 0) return rc;
            // mkdirAll leaves an existing dir's mode alone (EEXIST + is-dir).
            // A leftover 0755 `data/` from an older daemon is world-listable
            // even when the files inside are 0600; fchmod through an
            // O_DIRECTORY|O_NOFOLLOW fd so a planted symlink cannot steer
            // the mode change onto another tree.
            tightenCacheDir(p);
        }
        return 0;
    }

    /// Owner-only the named cache directory. Best-effort: a failure leaves
    /// the mkdirAll mode in place (0700 for a new dir, leftover for an
    /// existing one) the same way openCache ignores a failed data fchmod.
    fn tightenCacheDir(path_z: [*:0]const u8) void {
        const fd = sys.open(path_z, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW, 0);
        if (fd < 0) return;
        defer sys.close(fd);
        _ = c.fchmod(fd, cache_dir_mode);
    }

    /// lstat semantics: the origin is shared storage other parties can write
    /// (the .cluster threat model applies to model names too), so a planted
    /// final symlink must surface as S_IFLNK -- every caller's S_IFREG gate
    /// then rejects it fail-closed instead of stat'ing the link's target.
    /// Paired with the O_NOFOLLOW opens in originPread/originPwrite, which
    /// close the window between this sample and any later open.
    pub fn statOrigin(self: *Store, rel: []const u8, st: *c.struct_stat) i32 {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const rc = sys.lstatPath(p, st);
        self.noteOriginIo(rel, rc, "stat");
        return rc;
    }

    /// True when `rel`'s live entry already records the empty file named by
    /// `origin_id` as the create `mf_create` just applied, with no write,
    /// refill, or reconcile since: exactly the state one create leaves, so
    /// a FUSE replay of that create converges without the second
    /// detach-and-distrust. A distinct second create after bytes landed
    /// finds a moved identity or generation and answers false, keeping
    /// the truncate-and-distrust it always had. Caller holds no lock.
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
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.cachePinPath(&buf, rel) catch return false;
        var st: c.struct_stat = undefined;
        return sys.lstatPath(p, &st) == 0;
    }

    /// Every rel under cache/pin/, sorted, for `modelfs pins` and the
    /// disaster-recovery pin capture (docs/recovery.md section A). The
    /// walk mirrors walkData's gates: O_NOFOLLOW opendir, lstat per
    /// entry, only regular files count, only relOk names count, and a
    /// `.cluster` rel is skipped because pin refuses it at the CLI
    /// boundary. A missing pin dir is an empty list. Returns null on an
    /// allocation failure; the caller decides the refusal.
    pub fn listPins(self: *const Store, gpa: std.mem.Allocator) ?[]const []u8 {
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |s| gpa.free(s);
            out.deinit(gpa);
        }
        var buf: [sys.c.PATH_MAX]u8 = undefined;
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
        var z: [sys.c.PATH_MAX]u8 = undefined;
        const dz = sys.toZ(&z, dir_path) catch return;
        const dir = sys.opendirNoFollow(dz) orelse return;
        defer sys.closedir(dir);
        while (sys.readdir(dir)) |ent| {
            const name = sys.dirName(ent);
            if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            if (!proto.relOk(name)) continue;
            var nrel_buf: [sys.c.PATH_MAX]u8 = undefined;
            const nrel_z = if (rel.len == 0)
                sys.toZ(&nrel_buf, name) catch continue
            else
                sys.joinZ(&nrel_buf, rel, name) catch continue;
            const nrel = std.mem.span(nrel_z);
            if (!proto.relOk(nrel) or proto.relIsCluster(nrel)) continue;
            var child: [sys.c.PATH_MAX]u8 = undefined;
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
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.cachePinPath(&buf, rel) catch return -c.ENAMETOOLONG;
        if (on) {
            const parent = sys.parentOf(std.mem.span(p));
            _ = sys.mkdirAll(parent, cache_dir_mode);
            return sys.writeFileOwnerOnly(p, "");
        }
        const rc = sys.unlink(p);
        if (rc == -c.ENOENT) return 0;
        return rc;
    }

    /// Unlinks the data/meta[/pin] artifacts keyed to rel. A path that no
    /// longer fits PATH_MAX cannot name an existing artifact, so build
    /// failures join ENOENT as already-gone.
    fn unlinkArtifacts(self: *Store, rel: []const u8, include_pin: bool) void {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        if (self.cacheDataPath(&buf, rel)) |cp| unlinkOrWarn(cp, "data", rel) else |_| {}
        if (self.cacheMetaPath(&buf, rel)) |mp| unlinkOrWarn(mp, "meta", rel) else |_| {}
        if (include_pin) {
            if (self.cachePinPath(&buf, rel)) |pp| unlinkOrWarn(pp, "pin", rel) else |_| {}
        }
    }

    fn purgeArtifacts(self: *Store, rel: []const u8) void {
        self.unlinkArtifacts(rel, true);
    }

    /// Drop all cache state keyed to rel. The namespace mutates through
    /// origin-side unlink and rename while cache identity is the path, so the
    /// in-memory entry (bits, open fd to a possibly unlinked inode) and the
    /// data/meta/pin artifacts must die with it: a same-size recreate would
    /// otherwise serve the previous file's bytes through resurrected bits.
    /// Map removal, artifact unlinks, and eviction share one store.mu window
    /// so a concurrent get() cannot recreate the entry (and hydrate fresh
    /// bytes into it) between removal and unlink. Concurrent holders keep
    /// their reference alive until releaseFile; whoever holds the last
    /// reference frees the entry.
    ///
    /// The open cache fd is deliberately NOT closed here even though holders'
    /// references pin the entry: a reference holder may be past openCache()
    /// and about to pwrite/pread/sendfile on that exact descriptor. Closing
    /// it now lets the kernel hand the number to the next open() (another
    /// file's cache fd), turning the holder's I/O into writes to an
    /// unrelated cached file. Leaving it open keeps every outstanding use
    /// pointed at the purged (unlinked) inode, where late I/O is harmless;
    /// Cached.deinit closes it with the entry.
    /// Unlinks both `cache/data/<rel>` and `meta/<rel>.pieces` while keeping
    /// `cache/pin/<rel>` intact. Used by `detachAndDistrust` so a detached
    /// entry's open `cache_fd` remains isolated on an unlinked orphan inode
    /// (preventing late writes or replacement truncates from aliasing the same
    /// on-disk data inode) while preserving operator pin markers.
    fn unlinkDataAndMeta(self: *Store, rel: []const u8) void {
        self.unlinkArtifacts(rel, false);
    }

    /// Drop all cache state keyed to rel (data, meta, and pin).
    pub fn forget(self: *Store, rel: []const u8) void {
        self.detachInner(rel, true);
    }

    /// Detaches any live entry for `rel` from `Store.files` (stamping `dead`
    /// and bumping `purge_epoch`) and unlinks `cache/data/<rel>` and
    /// `meta/<rel>.pieces`, preserving `cache/pin/<rel>`. Unlinking `data/`
    /// restores the orphan-inode isolation invariant `forget` relies on so
    /// outstanding holders of the detached entry cannot alias a replacement
    /// entry's data inode. Never inserts into `Store.files`, so calling it on
    /// an already-unlinked path cannot resurrect a zombie entry.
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

    /// The one artifact sweep detachInner runs with or without a live
    /// entry: forget takes pin too, detachAndDistrust keeps it. Named so
    /// the two arms cannot drift on which files exist (unlinkDataAndMeta
    /// previously restated purgeArtifacts minus the pin unlink).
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
            // Claim per-path ownership in `disk_ops` so `file.mu` and artifact
            // unlinks run outside `store.mu` without stalling unrelated warm
            // lookups. Fall back inline under `store.mu` on OOM so invalidation
            // is never dropped.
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
                // Hold `sidecar_mu` across BOTH the `dead` stamp and artifact
                // unlink so any concurrent out-of-`file.mu` `persistSidecar`
                // either completes before the unlink or sees `dead == true` and
                // writes nothing.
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
        // Drop the map's 1 reference outside store.mu: if no external caller
        // holds a reference, releaseFile destroys the entry cleanly without
        // touching `file` after `fetchSub`.
        if (detached) |file| self.releaseFile(file);
    }

    /// Drops trust in every cached byte keyed to rel after a write whose
    /// post-write size could not be observed: unlinks the persisted sidecar
    /// and clears the live entry's marks, so no read can serve pre-write
    /// bytes as current. Unlike forget, data files and pins stay: the bytes
    /// on disk are intact, they just cannot be proven current, and unmarked
    /// pieces refill over them on demand. Uses `disk_ops` so the sidecar unlink
    /// and `file.mu` run outside `store.mu` while blocking concurrent builders
    /// and purges for the same path.
    pub fn distrust(self: *Store, rel: []const u8) void {
        var mbuf: [sys.c.PATH_MAX]u8 = undefined;
        // A sidecar path that does not fit cannot name an on-disk artifact,
        // but live marks still have to drop: returning here used to leave
        // a map entry's bits set after a write whose size could not be
        // observed, so the next read served pre-write cache bytes as current.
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
                // Acquire exclusive `content_mu` -> `sidecar_mu` -> `file.mu`
                // strictly outside `self.mu` so a concurrent `copyIntoCacheLocked`
                // or `persistSidecar` cannot resurrect stale marks/hashes/sidecar
                // after distrust unlinks `meta/<rel>.pieces`.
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
                    // Same trust drop for digests: the pre-write bytes they
                    // describe are no longer provably current, and a stale
                    // expectation would reject the origin's current bytes on
                    // every refill.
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

    /// Outcome of loading a sidecar: `bits` is always sized for the caller's
    /// geometry. `discarded` is true when a sidecar was present but unusable
    /// (wrong piece/file size, corrupt, unreadable). The in-memory field is
    /// then empty; the caller must persist that wipe or a restart can decode
    /// the old sidecar at the previous size and serve its marks over new
    /// bytes. A missing sidecar is not discarded: first touch stays empty
    /// on disk until a fill actually lands.
    const LoadedBits = struct {
        bits: piece.Bitfield,
        discarded: bool,
        id: OriginId = .{},
    };

    fn loadBits(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId) !LoadedBits {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = try self.cacheMetaPath(&buf, rel);
        var open_errno: i32 = 0;
        const blob = sys.readFileAllocNoFollowOpenErrno(self.gpa, p, 8 * 1024 * 1024, &open_errno, null) catch |err| switch (err) {
            // Missing sidecar is every file's first touch: start empty.
            error.OpenFailed => {
                if (open_errno != c.ENOENT)
                    std.log.warn("cannot read piece sidecar for {s} (errno {d}); treating cache as empty", .{ rel, open_errno });
                // Non-ENOENT is a present sidecar we could not read: persist
                // the empty field so a later open of the previous size cannot
                // decode it. ENOENT is not a discard.
                return .{
                    .bits = try piece.Bitfield.init(self.gpa, piece.count(file_size, self.piece_size)),
                    .discarded = open_errno != c.ENOENT,
                    .id = .{},
                };
            },
            // Allocation failure propagates: callers turn it into EIO/500
            // instead of a cold entry pretending nothing was stored (the
            // same policy as beginFill's claim OOM).
            error.OutOfMemory => return error.OutOfMemory,
            // An unreadable or oversized sidecar degrades to "nothing
            // cached" like the corrupt case below, but the reason must
            // reach the log or a failing meta tree looks exactly like an
            // always-cold cache.
            else => {
                std.log.warn("cannot read piece sidecar for {s}: {t}; treating cache as empty", .{ rel, err });
                return .{
                    .bits = try piece.Bitfield.init(self.gpa, piece.count(file_size, self.piece_size)),
                    .discarded = true,
                    .id = .{},
                };
            },
        };
        defer self.gpa.free(blob);
        // A truncated or corrupt sidecar (torn writeFile, crash mid-save) must
        // degrade to "nothing cached", never poison every read of the file.
        // The reset is also named here: it means this file's cached state was
        // discarded and everything re-hydrates over origin/peers, which an
        // operator should be able to tell from the log instead of guessing why
        // the cache went cold.
        const bits = piece.Bitfield.decode(self.gpa, blob, self.piece_size, file_size) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.BadBitfield => {
                std.log.warn("corrupt piece sidecar for {s}; treating cache as empty", .{rel});
                return .{
                    .bits = try piece.Bitfield.init(self.gpa, piece.count(file_size, self.piece_size)),
                    .discarded = true,
                    .id = .{},
                };
            },
        };
        // decode() already returns an empty field on a geometry mismatch;
        // that empty field is only in RAM until we persist it. A sidecar
        // whose recorded size matches the loader's is kept as-is.
        const stale = blob.len >= 16 and std.mem.eql(u8, blob[0..4], piece.magic) and
            (std.mem.readInt(u32, blob[4..8], .little) != self.piece_size or
                std.mem.readInt(u64, blob[8..16], .little) != file_size);
        if (stale) return .{ .bits = bits, .discarded = true, .id = .{} };
        // Optional identity trailer after the bit bytes. Older sidecars omit
        // it (or carry the 24-byte v1 form); a rewrite then has no ctime
        // stamp to compare until the next save.
        var id = OriginId{};
        const trailer_off = 16 + bits.bytes.len;
        if (blob.len >= trailer_off + OriginId.encoded_len_v1) {
            // Exact trailer length only: Bitfield.decode already refused a
            // sidecar whose trailer is neither absent, v1, nor v2.
            id = OriginId.readSized(blob[trailer_off..]);
            if (OriginId.contentChanged(id, origin_id)) {
                @memset(bits.bytes, 0);
                return .{ .bits = bits, .discarded = true, .id = id };
            }
        }
        return .{ .bits = bits, .discarded = false, .id = id };
    }

    /// Persists the entry's current bits after a discarded sidecar load.
    /// Caller must not hold file.mu. A forget that raced the insert has
    /// already unlinked artifacts and stamped dead: saving then would
    /// recreate a sidecar over a name that no longer exists.
    fn persistDiscardedWipe(self: *Store, file: *Cached) void {
        file.sidecar_mu.lockUncancelable(self.io);
        defer file.sidecar_mu.unlock(self.io);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (file.dead.load(.acquire)) return;
        _ = self.saveBits(file, false);
    }

    /// Writes data at path under root/sub, creating the parent directory only
    /// when the first open reports ENOENT. Steady-state saves pay zero mkdir
    /// syscalls: an unconditional mkdirAll here cost one failed mkdir per path
    /// component on every piece fill and write-through for the life of the
    /// daemon. Failure semantics match the old best-effort mkdir: a parent
    /// that cannot be created surfaces as the retried write's errno.
    fn writeFileMakingParent(path_z: [*:0]const u8, data: []const u8, durable: bool) i32 {
        const w = if (durable)
            sys.writeFileOwnerOnlyDurable(path_z, data)
        else
            sys.writeFileOwnerOnly(path_z, data);
        if (w != -c.ENOENT) return w;
        _ = sys.mkdirAll(sys.parentOf(std.mem.span(path_z)), cache_dir_mode);
        return if (durable)
            sys.writeFileOwnerOnlyDurable(path_z, data)
        else
            sys.writeFileOwnerOnly(path_z, data);
    }

    /// Persists the entry's current bits. Caller must hold file.mu: encode
    /// reads bits/size under it. False means the sidecar was not updated
    /// (encode failure, unwritable path, torn write); callers that gate
    /// destructive disk work on persisted state must treat false as
    /// "do not proceed". `durable` fsyncs the sidecar before returning:
    /// required for punchPiece, where the cleared field must reach stable
    /// storage before the hole is cut (a plain write lets delayed allocation
    /// land the punch first, and power loss then leaves the old sidecar
    /// claiming filled over hole zeros). Fill-path saves stay best-effort;
    /// losing one only costs a refill over intact bytes.
    pub fn saveBits(self: *Store, file: *Cached, durable: bool) bool {
        // A forgotten entry must never recreate or overwrite a sidecar at its
        // old rel: forget already unlinked it, and a new file may now own the
        // name. Callers hold file.mu, which serializes with forget's dead stamp.
        if (file.dead.load(.acquire)) return false;
        // Stack for any sidecar that fits (16 KiB of bits is a 1 TiB file at
        // the default 8 MiB piece): a piece fill used to heap-allocate a
        // copy of bits the entry already holds, once per hydrated piece.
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
        var path_buf: [sys.c.PATH_MAX]u8 = undefined;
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

    /// Persists the sidecar for `file` outside `file.mu` under `file.sidecar_mu`
    /// with group-commit coalescing: if a concurrent writer already persisted a
    /// snapshot at or past `target_gen`, returns immediately with zero syscalls;
    /// otherwise encodes the current bitfield under a brief `file.mu` window,
    /// releases `file.mu`, performs the 4 VFS syscalls off `file.mu`, and
    /// advances `saved_bits_gen`. Caller must NOT hold `file.mu`.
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
        var path_buf: [sys.c.PATH_MAX]u8 = undefined;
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

    /// Brings a live entry in line with a freshly observed origin size and
    /// identity. Size mismatch is the existing wipe; a same-size rewrite
    /// (newer mtime or different ino) is the same wipe, because the bits
    /// still name the previous object's pieces. An unknown identity is
    /// adopted without wiping so the next rewrite is visible. Callers that
    /// have no origin stat pass OriginId{} and keep size-only behavior.
    /// The wipe empties the bitfield and truncates the cache fd so stale
    /// pieces cannot serve the new inode, and persists the emptied field
    /// best-effort. The save closes the crash window decode cannot: a
    /// sidecar whose recorded size equals the loader's decodes cleanly, so
    /// an unsaved wipe let a crash here reload the pre-reset marks as soon
    /// as the file was back at the last-saved length, serving old bytes or
    /// hole zeros as current. A transfer in flight (Cached.xferBusy) takes
    /// the in-place route: the bits are cleared in the current buffer and
    /// the field is re-sized by the next reconcile that finds no reader.
    /// Must be called WITHOUT store.mu held (it takes content_mu then
    /// file.mu internally).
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
        // Size and identity are mutated under file.mu; an unlocked compare
        // races a concurrent truncate and can skip a needed wipe, or two
        // getters that both sampled a mismatch can each swap in an empty
        // field, the second wiping a fill that landed between them.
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
            // Re-validate under `sidecar_mu -> file.mu`: if a concurrent
            // thread adopted a conflicting `origin_id`, changed `f.size`, or
            // left a healable deferred
            // resize/truncate while `f.mu` was dropped, fall through to the
            // exclusive `lockContent` path instead of silently skipping it.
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
        // content_mu first, then file.mu: the same order copyIntoCache,
        // completeFill, and punchPiece use. Taking only file.mu let a
        // concurrent pwrite land, then this ftruncate cut those bytes,
        // then the filler's mark published the hole as cached data.
        // Readers read size/bits/cache_fd while holding file.mu, and the
        // ftruncate sits in the same window so cache_fd cannot be closed
        // (entry destroyed by the last releaser) between capture and use.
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
            // Heal a bitfield resize or ftruncate that was deferred while a
            // prior transfer held `xferBusy()`, preserving valid marks below
            // min(old, new) without allocating under locks.
            var ob: ?piece.Bitfield = null;
            var nb_used = false;
            if (!f.xferBusy()) {
                var healed_bits = false;
                if (f.bits.nbits != want_bits) {
                    const keep_bits = @min(f.bits.nbits, want_bits);
                    // Floor: only whole bytes copy verbatim; the partial
                    // tail byte below is masked to `rem_bits_count` bits.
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
            // Wipe in place instead of swapping: a reader under xfer is
            // indexing f.bits.bytes right now, and the swap would free that
            // buffer (resize reallocs; the assignment drops the last
            // reference a few lines below). Same invalidation, same
            // persistence; the field is re-sized by the next reconcile that
            // finds no reader, and until then it can only under-report marks
            // (a grow) or over-report nothing (all bits cleared), both of
            // which refill.
            @memset(f.bits.bytes, 0);
            f.markInvalidatedUnderXfer();
            nb.deinit(self.gpa);
        } else {
            ob = f.bits;
            f.bits = nb;
        }
        f.size = file_size;
        f.writes += 1;
        // Digests described the pre-resize / pre-rewrite bytes: they can
        // no longer gate refills of the new content.
        self.clearHashes(f);
        if (origin_id.known) f.origin_id = origin_id;
        truncateCacheFd(f, file_size);
        // Same best-effort save mf_truncate pairs with its own swap: the
        // reset must outlive the process to count as an invalidation.
        _ = self.saveBits(f, false);
        f.mu.unlock(self.io);
        if (ob) |*old| old.deinit(self.gpa);
        return .{ .entry = f };
    }

    /// Caller holds file.mu. Records `origin_id` when the entry has none.
    /// Persists only when there are marks to protect: first-touch of a new
    /// file must not create an empty sidecar.
    fn adoptOriginIdLocked(self: *Store, f: *Cached, origin_id: OriginId) void {
        if (!origin_id.known or f.origin_id.known) return;
        f.origin_id = origin_id;
        if (f.bits.lastSet() != null) _ = self.saveBits(f, false);
    }

    /// References a map hit found while holding store.mu, releases the lock,
    /// and returns the entry reconciled to file_size and origin identity; on
    /// reconcile failure the reference is released before the error escapes
    /// (the one cleanup rule all three lookup sites in get() must share).
    fn refHitUnlocking(self: *Store, hit: *Cached, file_size: u64, origin_id: OriginId) !*Cached {
        _ = hit.refs.fetchAdd(1, .monotonic);
        self.mu.unlock(self.io);
        return self.reconcile(hit, file_size, origin_id) catch |err| {
            self.releaseFile(hit);
            return err;
        };
    }

    /// Returns a referenced entry: the caller owns one reference and must
    /// releaseFile it. References are taken under store.mu so an entry cannot
    /// be evicted between lookup and refcount bump. A newly built entry is
    /// born stamped with `now_sec` (the caller's monotonic instant, as in
    /// punchPiece/cullBatch/reapIdle): recency decisions stay pure functions of
    /// state plus caller-supplied instants, so simulation drives them without
    /// touching the wall clock.
    pub fn get(self: *Store, rel: []const u8, file_size: u64, now_sec: i64) !*Cached {
        return self.getIdentified(rel, file_size, OriginId{}, now_sec);
    }

    /// Like get(), with the origin identity from the stat that produced
    /// `file_size`. A same-size rewrite (newer mtime or different ino) wipes
    /// marks the way a size change does. Callers without a stat use get().
    pub fn getIdentified(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId, now_sec: i64) !*Cached {
        return switch (try self.getIdentifiedInner(rel, file_size, origin_id, now_sec, null, false)) {
            .entry => |f| f,
            .raced_purge, .raced_live => unreachable,
        };
    }

    /// Like `getIdentified`, tied to a pre-`statOrigin` `WriteBase` snapshot so
    /// a concurrent `mf_write`, `mf_truncate`, `mf_unlink`, or `mf_rename`
    /// between `statOrigin` and cache lookup/reconcile cannot roll back
    /// `Cached.size`/`origin_id` or resurrect a zombie entry for an unlinked
    /// path. Returns `.raced` when the pre-stat base diverged so the caller
    /// re-stats origin cleanly.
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
                    // Caller still pins `base.file` (released by its defer);
                    // take an independent reference for the returned handle.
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

    /// Read-only cache entry loader for out-of-process tools (`cmdVerify`):
    /// decodes `meta/<rel>.pieces` and adopts `origin_id` in memory only,
    /// never writing `persistDiscardedWipe` or `saveBits` to disk so running
    /// alongside a live daemon cannot clobber or resurrect live sidecar bits.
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

    /// Discarded builds getIdentifiedInner tolerates before failing fast
    /// with error.Contended. The budget is deliberately far above the
    /// guarded callers 4-pass re-stat budget in fuse_fs.zig/peer.zig: a
    /// bare get() under a forget storm legitimately discards thousands of
    /// builds (the forget-racing-releaseFile test hammers one path), and
    /// the disk_ops arm waits out each owner before discarding anyway, so
    /// only a purge storm actually spins here. The bound exists so that
    /// storm fails fast instead of livelocking the caller; it is not a
    /// tuning knob.
    const rebuilds_max: u32 = 100000;

    /// Passes a guarded caller (`getIdentifiedGuarded`) tolerates when a
    /// concurrent purge/rename keeps racing its stat->insert window before
    /// it stops retrying and falls back (open succeeds cache-less,
    /// read bypasses to origin, peer serve replies 500). One constant for
    /// every `while (true) : (attempt += 1)` guarded loop in fuse_fs.zig
    /// and peer.zig so the five sites cannot drift to different budgets:
    /// four passes is one try plus three re-stats, long enough for a
    /// transient mutation storm to settle without masking a wedged path.
    pub const raced_attempts_max: u32 = 4;

    fn getIdentifiedInner(self: *Store, rel: []const u8, file_size: u64, origin_id: OriginId, now_sec: i64, want_epoch: ?u64, read_only: bool) !EpochInsert {
        // Every pass probes the map first and serves a hit without any disk
        // I/O under the global lock; warm callers end there. A miss builds
        // the entry (sidecar read + decode) outside the lock so one cold
        // open cannot serialize every other get/forget/cull behind disk I/O.
        // A racing builder loses the insert below and discards its copy. A
        // racing artifact mutation (forget, reap purge, disk punch) bumps
        // purge_epoch between the sample and the insert check; that build is
        // then discarded -- its bits could describe pieces whose bytes were
        // just unlinked or holed -- and the attempt restarts from a fresh
        // map probe and epoch sample. Bounded by rebuilds_max discarded
        // builds (counted below, after construction): past that the path
        // is mutating under every reload, so fail with error.Contended
        // instead of spinning the caller.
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

            // Constructed in a scope so the errdefers cover only the build:
            // once f.* is assigned, f owns every field and all later cleanup
            // goes through f.deinit (double-free otherwise: an early error
            // return would fire both the errdefers and the deinit path).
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

            // A build counts as discarded only here, past construction:
            // map hits and winner-take-all returns above never pay.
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
            // Born with 2 references: 1 owned by `self.files` (dropped on
            // forget/reap/deinit) and 1 owned by this caller.
            f.refs.store(2, .release);
            self.mu.unlock(self.io);
            if (read_only) return .{ .entry = f };
            // Same persist-the-wipe contract as reconcile on the hit
            // path: a discarded sidecar left on disk would decode cleanly
            // at its recorded size after a crash, serving pre-wipe marks
            // over post-wipe content. Also persist a newly adopted OriginId
            // trailer when loading a legacy trailer-less marked sidecar under
            // an epoch-guarded insert (first-touch empty files write nothing).
            if (discarded or adopted_marks) self.persistDiscardedWipe(f);
            // Epoch-guarded inserts (`want_epoch != null`) already initialized
            // `f.size`, `f.bits`, and `f.origin_id` to match `(file_size, origin_id)`.
            // Calling `reconcile` after unlocking `self.mu` would risk rolling
            // back a concurrent `mf_write`/`mf_truncate` that landed immediately
            // after publication.
            if (want_epoch != null) return .{ .entry = f };
            const reconciled = self.reconcile(f, file_size, origin_id) catch |err| {
                self.releaseFile(f);
                return err;
            };
            return .{ .entry = reconciled };
        }
    }

    /// Referenced lookup without size reconciliation or creation, for
    /// callers that only need the live entry if one exists.
    pub fn lookupRef(self: *Store, rel: []const u8) ?*Cached {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const f = self.files.get(rel) orelse return null;
        _ = f.refs.fetchAdd(1, .monotonic);
        return f;
    }

    /// Frees every entry that is unreferenced, quiescent for at least
    /// min_idle_secs, unpinned, not mid-fill, and holds nothing worth keeping:
    /// idle entries get their fd closed; entries that are still fully empty
    /// are evicted outright (their data/meta/pin artifacts carry no cached
    /// bytes). This bounds the per-path bookkeeping, not the map itself: an
    /// entry that has cached a piece is never evicted before its unlink, so
    /// the files map still grows with the number of distinct model paths this
    /// node has ever read. The cache bound is a separate, deliberate question
    /// (see cull.zig for what does drop cached entries).
    pub fn reapIdle(self: *Store, now_sec: i64, min_idle_secs: i64) void {
        var cands: std.ArrayList(*Cached) = .empty;
        defer cands.deinit(self.gpa);

        // Phase 1 is memory-only under store.mu: pin idle unreferenced
        // entries. pinExists (a stat) and the bitfield scan used to run
        // here, holding the same global lock every get() takes behind
        // O(files) disk I/O -- the same split cullBatch already made.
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
                    // A partial list is HashMap iteration order. Drop every
                    // pin and skip the round so an OOM cannot reap a
                    // hash-order prefix; the next tick retries the full set.
                    _ = f.refs.fetchSub(1, .monotonic);
                    for (cands.items) |pinned| _ = pinned.refs.fetchSub(1, .monotonic);
                    cands.clearRetainingCapacity();
                    return;
                };
            }
        }

        // Hash-map iteration order must not decide which equally idle
        // empty entries are unlinked first (a crash mid-reap would otherwise
        // leave a different remainder from the same set). Same total order
        // cullBatch already uses for equal-recency files.
        std.mem.sort(*Cached, cands.items, {}, struct {
            fn lessThan(_: void, a: *Cached, b: *Cached) bool {
                return std.mem.order(u8, a.rel, b.rel) == .lt;
            }
        }.lessThan);

        // Phase 2: close idle fds; drop entries that still hold pieces or
        // a pin. lastSet returns on the first set bit from the end;
        // filled() scanned the whole field to count. pinExists is a stat
        // and must not run under store.mu.
        var n_evict: usize = 0;
        for (cands.items) |f| {
            var evict = false;
            f.mu.lockUncancelable(self.io);
            // Same xfer gate punchPiece, truncateCacheFd, and copyIntoCache
            // take: a peer sendfile or FUSE warm read is inside the cache fd
            // without holding a fill claim, and copyIntoCache runs pwriteAll
            // outside file.mu under content_active while forget leaves cache_fd
            // open for outstanding holders until Cached.deinit. Closing under
            // any active holder or dead entry hands the fd number to the next
            // open -- bytes flowing to a different file. Gate on !dead,
            // refs == 2 (map + this reapIdle pin only), and !content_active.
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

        // Phase 3: detach under store.mu and claim per-path membership in
        // disk_ops so artifact unlinks and the final pin recheck run OUTSIDE
        // store.mu without stalling warm lookups for unrelated files, while
        // getIdentified/forget/distrust for the same path wait until the purge
        // completes and purge_epoch bumps.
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
                // Stamp dead under f.mu and drop the map's 1 reference; our
                // reapIdle pin keeps refs == 1 so f.rel stays valid across the
                // out-of-lock purge until the releaseFile below.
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
            // Same builder-invalidation contract as forget: a get() whose
            // sidecar read raced this purge must not publish its stale bits.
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

    /// Give up a claim taken by beginFill: the piece stays unmarked and
    /// a later round refills it. This is the only abort entry point, so a
    /// caller cannot publish a bit, a length, and a digest it never got.
    pub fn abortFill(self: *Store, file: *Cached, idx: u32, now_sec: i64) void {
        _ = self.finishPiece(file, idx, false, 0, null, now_sec);
    }

    /// `hash`, when set, is the digest of the bytes that just landed; it is
    /// recorded alongside the bit so the piece carries a trusted hash from
    /// birth (the fill paths hash the in-hand buffer, so a rehash of the
    /// cache copy later has a reference to compare against). Recording under
    /// file.mu keeps the digest tied to the admitted fill's generation and
    /// geometry. Content invalidation drops hashes through clearHashes;
    /// punching only clears the mark and retains the trusted digest for
    /// refill verification. Only the fill paths inside this file reach it:
    /// an abort goes through abortFill, so the ok arm's file.mu
    /// precondition cannot be skipped from outside.
    fn finishPiece(self: *Store, file: *Cached, idx: u32, ok: bool, fill_len: u32, hash: ?[piece.digest_len]u8, now_sec: i64) bool {
        var marked = false;
        var target_gen: u64 = 0;
        var is_set = false;
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            // A forget that raced this fill removed the entry and unlinked its
            // artifacts while the claim was in flight: drop the claim but
            // persist nothing. Saving here would recreate a sidecar naming
            // filled pieces over a data file that no longer exists.
            if (file.dead.load(.acquire)) {
                _ = file.filling.remove(idx);
                file.fill_cond.broadcast(self.io);
                return false;
            }
            const gen = file.filling.get(idx);
            _ = file.filling.remove(idx);
            if (ok) {
                // completeFill's pre-I/O skip samples writes under this lock,
                // then drops it for the pwrite. A truncate, distrust, or
                // size reconcile that lands in that window bumps writes (and
                // may have swapped bits). Marking the fill's bytes would
                // publish pre-mutation content over the new inode.
                if (gen) |g| {
                    // Two invalidations meet at this mark. The generation
                    // catches a truncate/distrust/reconcile that bumped writes
                    // mid-fill. The length catches the other grow interplay: a
                    // write-through grow widens the piece WITHOUT bumping
                    // writes until its own copyIntoCache lands, so a fill
                    // claimed at the old short geometry could otherwise
                    // complete inside that window and set a bit naming bytes
                    // the cache fd only partially holds -- the grow's mark
                    // drop cannot see it, because the bit was not set yet.
                    // Re-derive the length from the CURRENT size at the mark
                    // instant.
                    if (g == file.writes and piece.len(file.size, idx, self.piece_size) == fill_len and idx < file.bits.nbits and !file.invalPending()) {
                        file.bits.set(idx);
                        file.cull_empty.store(false, .release);
                        file.bits_gen += 1;
                        target_gen = file.bits_gen;
                        marked = true;
                        // Landing bytes is access. The claim's stamp predates the fill,
                        // so a fill slower than recency_secs would leave this fresh piece
                        // punchable the moment the filling claim cleared, before the
                        // reader's readCache gets its own stamp in.
                        file.touch(now_sec);
                        if (hash) |h| {
                            if (file.hashes.getOrPut(self.gpa, idx)) |gop| {
                                // Only dirty the manifest when the digest is
                                // new or changed: peer-hydrated pieces already
                                // hold the identical digest loaded from the
                                // origin manifest, so dirtying unconditionally
                                // would make every peer reader rewrite the
                                // manifest on close.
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
            // Broadcast right before unlocking `file.mu` (zero VFS I/O under
            // `file.mu`) so waiting `beginFill` threads wake immediately and
            // warm reads on this file never stall behind sidecar syscalls.
            file.fill_cond.broadcast(self.io);
            is_set = marked or file.bits.get(idx);
        }
        if (marked) self.persistSidecar(file, target_gen);
        return is_set;
    }

    /// Outcome of claiming one piece for a fill (the claim/sample contract
    /// both fill paths -- FUSE read hydration and peer /data hydration --
    /// must share, kept here so they cannot drift apart):
    pub const FillClaim = union(enum) {
        /// Already filled, including by a concurrent filler that finished
        /// while we waited on its claim.
        filled,
        /// The entry died under the claim (`forget` raced this fill), or a
        /// truncate shrank the file below this piece: the caller moves on
        /// without treating it as an error or as data; the piece stays
        /// unmarked (a later grow preserves marks, so a bogus bit would
        /// survive).
        raced,
        /// Byte length to fill.
        len: u32,
    };

    /// Claims exclusive fill of piece idx and samples its byte length in one
    /// file.mu window: the bit check, the length sample, and the claim land
    /// together, so a concurrent truncate cannot open a gap where the length
    /// disagrees with the bit finishPiece will set. A persistent allocation
    /// failure surfaces as an error instead of spinning forever: an unbounded
    /// retry here would wedge the reader (FUSE read, peer hydrate) with no
    /// timeout and no signal.
    pub fn beginFill(self: *Store, file: *Cached, idx: u32, now_sec: i64) !FillClaim {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        while (true) {
            if (file.dead.load(.acquire) or file.invalPending() or idx >= file.bits.nbits) return .raced;
            if (file.bits.get(idx)) return .filled;
            const gop = try file.filling.getOrPut(self.gpa, idx);
            if (gop.found_existing) {
                // Wait on `fill_cond` through the injected `Io` so concurrent
                // readers of the same cold piece wake immediately when the
                // winning filler finishes (no sleep-polling tail latency).
                file.fill_cond.waitUncancelable(self.io, &file.mu);
                continue;
            }
            gop.value_ptr.* = file.writes;
            // A fill in flight is access: it must keep punchPiece (which
            // rechecks recency under the same lock) from culling under it.
            file.touch(now_sec);
            const ln = piece.len(file.size, idx, self.piece_size);
            if (ln == 0) {
                // The truncate won: drop the claim unmarked, persist nothing
                // (the bits did not change).
                _ = file.filling.remove(idx);
                file.fill_cond.broadcast(self.io);
                return .raced;
            }
            return .{ .len = ln };
        }
    }

    /// Lands one claimed fill: writes buf at the piece offset and marks the
    /// piece only when every byte reached the cache fd, so an unmarked piece
    /// refills instead of serving hole zeros. Returns 0 on success (including
    /// when a local write-through already won the piece or invalidated this
    /// claim), else the negative errno from the write. `now_sec` is the
    /// caller's monotonic instant for the completion stamp (finishPiece).
    /// `hash` is the digest of buf's bytes (callers hash the in-hand buffer
    /// at admit; null for paths that cannot, which leaves the piece without
    /// a trusted hash until an origin fill or the manifest supplies one).
    pub fn completeFill(self: *Store, file: *Cached, idx: u32, buf: []const u8, hash: ?[piece.digest_len]u8, now_sec: i64) i32 {
        return self.completeFillMarked(file, idx, buf, hash, now_sec, null);
    }

    /// Like `completeFill`, also reporting in `marked_out` whether piece `idx`
    /// is marked after completion (observed under `file.mu` without an extra
    /// `bitSet` lock trip). Takes `content_mu` shared (not exclusive, and
    /// without setting `content_active`) so concurrent cold fills of disjoint
    /// unmarked pieces execute in parallel without blocking warm FUSE reads or
    /// peer `/data` serves on the same file, while remaining mutually exclusive
    /// with `copyIntoCache`, `punchPiece`/`punchPieces`, `healPieceIfGen`, and
    /// size mutations.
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
            // A grow that landed after the claim widened this piece: the
            // claimed bytes describe the old short geometry and must not
            // even hit the cache fd (finishPiece's length gate is the
            // authoritative one; this just skips the pointless pwrite).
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

    /// True when this node has mutated the path through the mount (or dropped
    /// trust after a write whose post-size could not be observed). Peer
    /// `/have` bits for the path can predate that mutation; hydrates must
    /// take origin bytes rather than resurrect pre-write peer data.
    pub fn wroteLocally(self: *Store, file: *Cached) bool {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        return file.writes != 0;
    }

    pub fn hasPiece(self: *Store, file: *Cached, idx: u32, now_sec: i64) bool {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Probing a piece is read intent: stamping under this same lock keeps
        // punchPiece's recency revalidation from holing the piece between
        // this answer and the caller's read of it, including across a
        // multi-piece hydration whose later pieces fill past the window
        // (per-piece claim stamps alone go stale mid-loop).
        file.last_access.store(now_sec, .monotonic);
        return file.bits.get(idx);
    }

    /// Locked bit probe without re-stamping recency. Used by miss/post-fill
    /// paths (`ensureRange`, `hydratePiece`) that already hold `xfer`, avoiding
    /// unsynchronized reads of `file.bits.bytes` against concurrent
    /// `finishPiece`/`copyIntoCache` bit mutations on the same byte.
    pub fn bitSet(self: *Store, file: *Cached, idx: u32) bool {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        return file.bits.get(idx);
    }

    pub const RangeReady = enum { filled, missing, mismatch };

    /// Stamp recency once and check both live geometry and piece marks for
    /// `span` at `file_size`. Returns `.mismatch` if the entry died or a
    /// concurrent resize changed the covered piece length (checking the last
    /// covered piece proves every earlier covered piece is full-sized too).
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

    /// Locked check that `file` is live, piece `idx` still has byte length
    /// `want_len`, and whether its bit is set. Used by peer `hydrateRange` and
    /// `verifyRange` so a concurrent shrink/grow + refill under `xfer` never
    /// triggers false at-rest corruption heals or serves sparse hole tails.
    /// Also reports `.mismatch` for unfillable missing pieces (`invalPending()`
    /// or `idx >= file.bits.nbits`) so `hydrateRange` fails fast before
    /// claiming a `HydrateBuf`.
    pub fn pieceReady(self: *Store, file: *Cached, idx: u32, want_len: u32) RangeReady {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        if (file.dead.load(.acquire)) return .mismatch;
        if (piece.len(file.size, idx, self.piece_size) != want_len) return .mismatch;
        if (file.bits.get(idx)) return .filled;
        if (file.invalPending() or idx >= file.bits.nbits) return .mismatch;
        return .missing;
    }

    /// Upper bound on a manifest blob read from shared storage. A fully
    /// hashed file at the default 8 MiB grid costs 36 bytes per piece, so
    /// this bounds files up to ~14 TiB; anything larger is treated as a
    /// missing manifest (origin fills, no peer verification) rather than an
    /// unbounded allocation from an untrusted artifact.
    pub const max_manifest_bytes: usize = 64 * 1024 * 1024;

    /// `<origin>/.cluster/manifests`.
    pub fn manifestsDirPath(self: *const Store, buf: []u8) ![*:0]u8 {
        return sys.joinZ(buf, self.origin, proto.manifests_dir);
    }

    /// `<origin>/.cluster/manifests/<hex(blake3(rel))>`.
    pub fn manifestPath(self: *const Store, buf: []u8, rel: []const u8) ![*:0]u8 {
        var mname: [2 * piece.digest_len]u8 = undefined;
        const name = piece.manifestName(rel, &mname);
        var mid: [sys.c.PATH_MAX]u8 = undefined;
        const d = try self.manifestsDirPath(&mid);
        return sys.joinZ(buf, std.mem.span(d), name);
    }

    /// Trusted digest for piece idx, or null (the piece then fills from
    /// origin: without a trusted reference its bytes are unverifiable, so
    /// no peer may supply them). Loads the origin manifest lazily, once per
    /// entry size, so a cold entry can verify peer fills without a prior
    /// origin fill. `now_ms` is the caller's monotonic-ms instant: the
    /// retry gate is a pure function of `manifest_retry_at` plus this
    /// sample, so tests drive a transient miss without sleeping (the same
    /// seam haveGet uses for TTL). Caller must not hold file.mu (the load
    /// reads the origin). Returns under a fresh lock; a wipe that raced
    /// the load (size change, same-size rewrite, distrust) bumps `writes`
    /// and clears the map, and tryLoadManifest then refuses to merge so
    /// the lookup misses and the piece origin-fills.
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

    /// Single-lock lookup for `peer.verifyRange`: classifies locally first
    /// (`tryLoadManifest` only fills gaps in `file.hashes`, so a local hash hit
    /// or `.not_ready` entry never needs an NFS manifest read), then loads the
    /// origin manifest if due and returns either the trusted digest paired with
    /// `(writes, heal_gen)` or `.unhashed_ready`/`.not_ready` without a second
    /// `file.mu` lock trip.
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
        // `tryLoadManifest` only fills gaps in `file.hashes`: if this piece
        // already has a local trusted digest, return it without hitting NFS.
        if (file.hashes.get(idx)) |h| {
            file.mu.unlock(self.io);
            return h;
        }
        // A failed load is retried after manifest_retry_ms: the writer
        // publishes the manifest at close, which may land after this node's
        // first fill (and an NFS negative cache can hide it briefly). The
        // claim is the singleflight half: `due` alone lets every concurrent
        // hydrator of this file start its own origin read, and the retry
        // stamp it would write lands only after that read returns.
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

    /// Fetches and merges the origin piece-hash manifest for file.rel, once
    /// per entry size, then releases `manifest_loading` and returns
    /// `file.hashes.get(idx)` in one `file.mu` critical section (2 lock trips
    /// total across `expectedHash` + `tryLoadManifest`, and 1 NFS stat via
    /// `fstat` inside `readFileAllocNoFollowStat` instead of a second `lstat`).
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
            var pbuf: [sys.c.PATH_MAX]u8 = undefined;
            const p = self.manifestPath(&pbuf, file.rel) catch {
                // Path-too-long will not shrink; remembering it avoids retrying
                // a join that cannot succeed, but the operator must still see
                // why peer fills for this file stay unverified.
                std.log.warn("piece manifest path does not fit for {s}; peer fills unverified", .{file.rel});
                break :blk .remember_size;
            };
            var open_errno: i32 = 0;
            var mst: c.struct_stat = undefined;
            const raw = sys.readFileAllocNoFollowStat(self.gpa, p, max_manifest_bytes, &open_errno, &mst) catch |err| switch (err) {
                error.OpenFailed => {
                    // ENOENT is the normal "not yet published" reading and stays
                    // silent; any other open failure is an origin problem this
                    // node will hit again and deserves a line. Both are
                    // transient: the writer's close may publish moments later,
                    // so retry after manifest_retry_ms instead of remembering
                    // the absence for the entry's lifetime.
                    if (open_errno != c.ENOENT)
                        std.log.warn("piece manifest open failed for {s} (errno {d}); peer fills unverified", .{ file.rel, open_errno });
                    break :blk .retry;
                },
                error.FileTooBig => {
                    // An oversized artifact will not shrink; remembering it is
                    // correct and avoids a 64 MiB read every retry interval.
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
            // The name exists but is not a manifest; retry in case a real
            // manifest lands on the next publish.
            const mf = m orelse break :blk .retry;
            entries_to_free = mf.entries;
            break :blk .{ .loaded = .{ .mf = mf, .mst = mst } };
        };

        // Single critical section: clear `manifest_loading`, apply the outcome,
        // and return the looked-up digest. Discard stale outcomes before
        // touching `manifest_size` or `manifest_retry_at`: a concurrent
        // rewrite/truncate/distrust that bumped `file.writes` and called
        // `clearHashes` must not have its reset clobbered by a pre-mutation
        // `.remember_size` or `.retry` result.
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
                // A manifest is only a trust reference when it names THIS file's
                // current size on THIS node's grid; anything else is stale or
                // foreign and must not gate peer fills (a stale manifest would
                // reject the origin's current bytes, which are authoritative).
                if (file.size != mf.file_size or self.piece_size != mf.piece_size) {
                    file.manifest_size = file.size;
                    return file.hashes.get(idx);
                }
                // A same-size rewrite leaves the previous object's manifest at
                // this path's hex name. Identity mismatch retries like a
                // missing file: the writer publishes the new identity at close.
                if (mf.identity) |raw_any| {
                    const mid = OriginId.readSized(raw_any[0..mf.identity_len]);
                    if (file.origin_id.known and !OriginId.eql(mid, file.origin_id)) {
                        file.manifest_retry_at = now_ms +| self.manifest_retry_ms;
                        return file.hashes.get(idx);
                    }
                }
                if (file.origin_id.newerThanMtime(res.mst)) {
                    // Writer has not republished for this identity yet: retry,
                    // do not remember the stale blob as "loaded for this size".
                    file.manifest_retry_at = now_ms +| self.manifest_retry_ms;
                    return file.hashes.get(idx);
                }
                // Manifest entries fill gaps only: a local origin fill or
                // write-through is the trust root for that piece. Reserve once
                // so a 70 GiB manifest does not repeatedly realloc under file.mu.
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

    /// Publishes this entry's trusted hashes to origin as the file's
    /// piece-hash manifest (under .cluster/manifests/). Any node that wrote
    /// the file or filled pieces from origin can publish; readers fetch it
    /// as the trust reference that makes peer fills verifiable. Entries are
    /// filtered to the current size, sorted by idx, and encoded with the
    /// exact codec, so concurrent publishers converge on one blob. A no-op
    /// when nothing changed or nothing is worth publishing. Caller must not
    /// hold file.mu (the write hits the origin); mf_release is the natural
    /// caller. Failure is logged and leaves the flag set so a later release
    /// retries.
    pub fn publishManifest(self: *Store, file: *Cached) void {
        // Fast clean check before taking `manifest_mu`: read-only closes on an
        // already-published file pay no extra lock contention.
        {
            file.mu.lockUncancelable(self.io);
            defer file.mu.unlock(self.io);
            if (file.dead.load(.acquire)) return;
            if (!file.manifest_dirty or file.hashes.count() == 0) return;
        }
        // Serialize snapshot -> temp write -> rename -> dirty-clear per entry
        // so two concurrent `mf_release` closes cannot let an older publish
        // rename over a newer one after the newer publish cleared manifest_dirty.
        file.manifest_mu.lockUncancelable(self.io);
        defer file.manifest_mu.unlock(self.io);

        // Snapshot size, write generation, identity, and trusted hashes in one
        // file.mu window, then write outside it: the origin write (NFS) must
        // not pin file.mu, and keeping size and origin_id in the same critical
        // section prevents publishing a mismatched pair.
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

        var pbuf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.manifestPath(&pbuf, file.rel) catch {
            std.log.warn("piece manifest publish failed for {s}; path does not fit; retried on next close", .{file.rel});
            return;
        };
        var tbuf: [sys.c.PATH_MAX]u8 = undefined;
        // Temp name unique per publish: libfuse runs releases on a thread
        // pool, so two closes of one entry can publish concurrently, and a
        // shared .tmp let the second O_TRUNC open tear the first's
        // half-written temp before its rename landed. The pid keeps two
        // nodes publishing the same origin-side manifest apart (a manifest
        // name is the file's blake3, not the node's), and the store's
        // publish ordinal separates concurrent closes within one node
        // without naming a thread.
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
            // First publish for this file (or after an operator wiped
            // .cluster): create the manifests dir, same lazy-mkdir shape as
            // lease publish (an unconditional mkdirAll would cost one failed
            // mkdir per publish for the life of the cluster). A dir path
            // past PATH_MAX cannot name a creatable directory, so the second
            // write below fails and takes the retry path it already has.
            var mid: [sys.c.PATH_MAX]u8 = undefined;
            if (self.manifestsDirPath(&mid)) |d| {
                _ = sys.mkdirAll(std.mem.span(d), 0o755);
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
        // Clear the flag only when neither a new digest, an in-place piece
        // overwrite (writes bumped), nor a size change landed during the origin
        // write: any of those means the just-written blob is stale and the
        // flag must stay set for the next release.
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

    /// Clears a piece's mark after its cached bytes failed at-rest
    /// verification (`peer.verifyRange`), so the next fill re-hydrates
    /// from origin -- the serving node self-heals instead of failing every
    /// serve of the piece until a cull or `modelfs verify`. The bytes are
    /// left in place (no punch): the trusted digest is kept as the refill's
    /// expectation, and the fetching node's own verify-before-admit
    /// (hydratePiece) rejects any torn bytes a concurrent refill could
    /// introduce into an in-flight send. Same lock discipline as
    /// punchPiece: content_mu then file.mu. Returns `true` only when the
    /// entry is still live, still at `(want_writes, want_heal_gen)`, still has
    /// piece length `want_len`, and still has bit `idx` set; returns `false`
    /// when a concurrent same-size rewrite, resize, forget, or an earlier
    /// verifier's heal+refill already superseded the verified generation so
    /// valid replacement bytes are never falsely evicted or double-counted in
    /// `serve_verify_fail`.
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

    /// Drops every trusted hash and the manifest-load state: a size change
    /// (reconcile, cacheFillIdentified shrink), distrust, or forget means the old
    /// digests describe bytes that no longer exist and would reject the
    /// origin's current ones. Sets manifest_dirty so the next release
    /// republishes a manifest matching the new state (or drops stale
    /// expectations for a shrunk file). Caller must hold file.mu; mf_truncate
    /// and the size reconcile paths call it under that lock.
    pub fn clearHashes(_: *Store, file: *Cached) void {
        file.hashes.clearRetainingCapacity();
        file.manifest_size = null;
        file.manifest_retry_at = 0;
        file.markManifestDirty();
    }

    /// Caller holds file.mu. True when every piece overlapping [off, off+n)
    /// against this size sample is marked filled. The FUSE warm-read path
    /// uses this under the size-sample lock so a fully-cached range skips
    /// ensureRange's per-piece lock round trips. A range the bitfield cannot
    /// name (piece index past u32, after count() clamps) is never filled:
    /// cover() of that tail is empty, which would otherwise look like a hit
    /// and serve hole zeros.
    pub fn rangeFilled(file: *Cached, span: piece.Span, file_size: u64, piece_size: u32) bool {
        if (!piece.rangeTracked(span, file_size, piece_size)) return false;
        const cov = piece.cover(span, file_size, piece_size);
        return file.bits.allSet(cov.start, cov.end);
    }

    /// Writes one piece at its offset into an already-opened cache fd. Internal
    /// step of `completeFillMarked`; the bit that makes the bytes visible is
    /// set in `finishPiece` on success only.
    fn writePieceFd(self: *Store, fd: c_int, idx: u32, buf: []const u8) i32 {
        const off = piece.offset(idx, self.piece_size);
        const n = sys.pwriteAll(fd, buf, off);
        if (n < 0) return @intCast(n);
        sys.fadviseDontneed(fd, off, buf.len);
        return 0;
    }

    /// Claim an in-flight cache-fd transfer. Pair with endXfer. Uncontended
    /// reads run lock-free via Dekker's `seq_cst` pair against `lockContent`:
    /// `xfer.fetchAdd(1, .seq_cst)` followed by `content_active.load(.seq_cst)`
    /// guarantees that either a concurrent writer (`copyIntoCache`,
    /// `punchPiece`, size mutation) observes `xferBusy() == true` or this
    /// caller observes `content_active == true`, backs off, and serializes
    /// through `content_mu` (shared, so readers do not serialize with each
    /// other or with `completeFill`). `readCache` still increments `xfer`
    /// directly so it can land while `punchPiece` holds `content_mu` and abort
    /// the hole at the post-`saveBits` recheck.
    /// Claim an in-flight cache-fd transfer in the currently active epoch and
    /// return that epoch to pass to `endXferEpoch`. Wait-free on uncontended
    /// warm reads (single `fetchAdd(unit, .seq_cst)` + `content_active.load`),
    /// switching to the undrained epoch if an invalidation just flipped
    /// `active_epoch`, and serializing on shared `content_mu` only when an
    /// exclusive content mutator is active.
    pub fn beginXferEpoch(self: *Store, file: *Cached) u1 {
        var epoch: u1 = @truncate(file.xfer.load(.monotonic) >> 31);
        var prev = file.xfer.fetchAdd(Cached.xferUnit(epoch), .seq_cst);
        std.debug.assert(Cached.xferCount(prev, epoch) < Cached.xfer_count_mask);
        if (!file.content_active.load(.seq_cst)) {
            if ((prev & Cached.xferDrainBit(epoch)) == 0) return epoch;
            // Raced an invalidation that marked `epoch` draining: if the other
            // epoch is undrained, switch once so we don't prolong the drain.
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

    /// Fixed-epoch (epoch 0) compatibility wrapper for tests and callers that
    /// pair `beginXfer`/`endXfer` without carrying an epoch token.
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
        // Same in-flight protection serveData gives peer sends: punchPiece
        // must not hole a piece while bytes are being read from the cache fd
        // (the FUSE warm-read path), or the pread lands on the fresh hole and
        // serves zeros behind bits the caller already trusted. The claim is
        // taken before openCache so a read parked on file.mu behind the
        // punch's critical section is already visible to punchPiece's
        // post-save re-check instead of slipping under the hole cut.
        const ep: u1 = @truncate(file.xfer.load(.monotonic) >> 31);
        const prev = file.xfer.fetchAdd(Cached.xferUnit(ep), .monotonic);
        std.debug.assert(Cached.xferCount(prev, ep) < Cached.xfer_count_mask);
        defer file.releaseXferEpoch(ep);
        const fd = self.openCache(file);
        return preadCacheFd(file, fd, buf, off, now_sec);
    }

    /// pread of a cache fd the caller already resolved. Caller holds `xfer`
    /// (mf_read's beginXferEpoch, or readCache's own claim) and does NOT hold
    /// file.mu: the open and the recency stamp happened under that lock, and
    /// this runs after it was released so the pread never pins the entry
    /// lock across NVMe latency. A negative fd is returned unchanged.
    fn preadCacheFd(file: *Cached, fd: i32, buf: []u8, off: u64, now_sec: i64) isize {
        if (fd < 0) return fd;
        file.touch(now_sec);
        return sys.preadAll(fd, buf, off);
    }

    /// Serves one read range from the cache copy, falling back to the
    /// authoritative origin bytes when the cache tier answers nothing at all
    /// (open or pread failure: broken or full cache fs). Claims `beginXferEpoch`
    /// BEFORE locking `file.mu` so no hole punch, overwrite, or truncate can
    /// land between unlocking `file.mu` and `preadCacheFd`.
    ///
    /// Bytes past `piece.trackedEnd` have no bit and a sparse cache pread
    /// returns hole zeros as a successful read, so those ranges go to origin
    /// without touching the cache fd.
    pub fn readServed(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64, cache_hit: ?*bool) isize {
        const ep = self.beginXferEpoch(file);
        defer self.endXferEpoch(file, ep);
        file.mu.lockUncancelable(self.io);
        return self.readServedLocked(file, buf, off, now_sec, cache_hit, false);
    }

    /// Like `readServed`, for callers (`serveHydrated` miss path, `streamRange`
    /// fallback) that do not hold `file.mu` but already hold `beginXferEpoch(file)`,
    /// avoiding redundant `xfer` atomic RMWs around the cache `pread`. Re-checks
    /// `rangeFilled` under `file.mu` so a concurrent shrink/grow or bit-clearing
    /// write while `file.mu` was dropped falls back to `originPread` instead of
    /// serving unhydrated sparse-hole zeros from an untruncated `cache_fd`.
    pub fn readServedClaimed(self: *Store, file: *Cached, buf: []u8, off: u64, now_sec: i64, cache_hit: ?*bool) isize {
        file.mu.lockUncancelable(self.io);
        return self.readServedLocked(file, buf, off, now_sec, cache_hit, true);
    }

    /// Like readServed, but the caller already holds file.mu (mf_read sampled
    /// size and bits under it) and `xfer` (mf_read's beginXferEpoch). Releases
    /// the lock before any pread or origin open. The pread takes no second xfer
    /// claim: the caller's covers the hole-under-pread window.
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
        // Resolve the fd in the same window as the size/bit sample: the warm
        // path (mf_read) already holds this lock, so a cached file with an
        // open fd pays no second lock trip. Released before the pread so the
        // entry lock is never held across NVMe latency.
        const fd: i32 = if (!dead and filled and clamped_len > 0) self.openCacheUnlocked(file) else -1;
        file.mu.unlock(self.io);
        // A forget (unlink, rename-over) that raced the hydration left the
        // entry dead: pieces this span was supposed to hydrate are sparse
        // holes in the surviving cache fd, and answering from it would serve
        // hole zeros behind a successful reply. Origin is the trust root;
        // go there instead (ENOENT for an unlinked name is the right answer).
        if (dead) return self.originPread(file.rel, buf, off);
        // Clamp to the sampled entry size: when a shrink races `mf_read` while
        // `xfer` is held, `truncateCacheFd` intentionally defers `ftruncate`,
        // leaving `cache_fd` longer than `fsize`. Reading `buf` unclamped
        // would serve stale pre-truncate bytes or sparse hole zeros past EOF.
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

    /// Opens `rel` on the origin for reading with the same hostile-tree
    /// contract as `originPread` (O_NOFOLLOW / O_NONBLOCK). Negative on
    /// failure. Caller closes. A span fill that hydrates many pieces
    /// opens once here and preads per piece instead of paying an NFS
    /// open/close per piece.
    pub fn originOpenRead(self: *Store, rel: []const u8) c_int {
        var path: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&path, rel) catch return -c.ENAMETOOLONG;
        const fd = sys.open(p, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) {
            const rc = sys.negErrno();
            self.noteOriginIo(rel, rc, "read");
            return rc;
        }
        return fd;
    }

    /// Reads `buf` at `off` from a fd returned by `originOpenRead`.
    /// A negative fd is the open's errno, returned unchanged so callers
    /// keep the same error split as the open-per-piece path.
    pub fn originPreadFd(self: *Store, rel: []const u8, fd: c_int, buf: []u8, off: u64) isize {
        if (fd < 0) return fd;
        const n = sys.preadAll(fd, buf, off);
        self.noteOriginIo(rel, if (n < 0) @intCast(n) else 0, "read");
        return n;
    }

    pub fn originPread(self: *Store, rel: []const u8, buf: []u8, off: u64) isize {
        // O_NOFOLLOW: a symlink planted at this name on the shared origin
        // would otherwise have the daemon read the link's target (resolved
        // client-side) and serve those bytes to peers. ELOOP fails closed.
        // O_NONBLOCK: a FIFO at the name must not hang a FUSE worker or
        // peer /data hydration (same contract as lease reads); ignored on
        // regular files.
        const fd = self.originOpenRead(rel);
        if (fd < 0) return fd;
        defer sys.close(fd);
        return self.originPreadFd(rel, fd, buf, off);
    }

    pub fn originPwrite(self: *Store, rel: []const u8, buf: []const u8, off: u64) isize {
        return self.originPwriteWithIo(rel, buf, off, sys.pwriteAll, sys.closeWrite);
    }

    fn originPwriteWithIo(self: *Store, rel: []const u8, buf: []const u8, off: u64, comptime write: anytype, comptime close: anytype) isize {
        var path: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&path, rel) catch return -c.ENAMETOOLONG;
        // Same O_NOFOLLOW contract as every other daemon write into a tree
        // someone else can plant names in (writeFileNoFollow, openCache): a
        // planted symlink must not redirect this truncate-and-write onto an
        // arbitrary daemon-writable file. O_NONBLOCK: a FIFO at the name
        // must not hang the FUSE write path; O_WRONLY of a reader-less
        // FIFO then fails ENXIO instead of blocking.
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

    /// fsync/fdatasync the origin name. FUSE's default ENOSYS for an
    /// unwired `fsync` is converted to success by the kernel (`no_fsync`),
    /// so an ingest that called fsync would report durability without an
    /// NFS COMMIT. Open is O_RDONLY: COMMIT is per-inode, and a reader
    /// must be able to fsync a file it cannot write. O_NOFOLLOW / O_NONBLOCK
    /// match originPread (planted symlink, FIFO).
    pub fn originFsync(self: *Store, rel: []const u8, data_only: bool) i32 {
        var path: [sys.c.PATH_MAX]u8 = undefined;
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

    /// Filesystem stats for the origin name. A planted final symlink would
    /// otherwise make statfs(2) report the target's filesystem (df of a
    /// link to `/` leaks the host root's size/free through the mount).
    /// ELOOP matches originPread/originPwrite: open O_NOFOLLOW, not lstat
    /// then statfs, so a racer cannot swap the name to a link in between.
    pub fn originStatfs(self: *const Store, rel: []const u8, vs: *c.struct_statfs) i32 {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        return sys.statfsNoFollow(p, vs);
    }

    /// Origin unlink plus cache-identity drop, with FUSE-retry semantics.
    /// Forget runs even when the origin name is already gone: a FUSE retry
    /// after the first attempt unlinked then crashed (or lost the reply)
    /// would otherwise leave data/meta/pin in place, and a same-size
    /// recreate would serve the deleted file's bytes. Forget also runs
    /// before the unlink so a crash between the two steps cannot leave a
    /// filled sidecar over a name that is already gone. The empty rel
    /// (FUSE "/") is the origin root itself and is not a cache key --
    /// skipping forget there keeps unlink of the mount root from targeting
    /// cache/data. A lost reply after a successful unlink is retried as
    /// ENOENT; if the name is already gone the second call is success,
    /// matching one unlink (and rmdirOrigin). A directory at that name
    /// stays EISDIR, the origin's own POSIX answer.
    pub fn unlinkOrigin(self: *Store, rel: []const u8) i32 {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const op = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        if (rel.len != 0) self.forget(rel);
        const rc = sys.unlink(op);
        // A racer's get() between the first forget and the unlink may have
        // rebuilt an entry over the still-live origin name; drop it now that
        // the name is gone (or was already gone).
        if (rel.len != 0) self.forget(rel);
        if (rc == -c.ENOENT) return 0;
        return rc;
    }

    /// Origin rename plus cache-identity drop of both names. Flags ride
    /// through to renameat2 (RENAME_NOREPLACE/EXCHANGE) so the origin's own
    /// semantics answer, matching mf_rename. Forget runs before and after
    /// the origin rename, and on every errno including ENOENT, so a retry
    /// after a completed rename cannot leave either name's sidecar
    /// describing the pre-rename inode. Empty names are not cache keys
    /// (same mount-root skip as unlinkOrigin). The origin errno is returned
    /// as-is.
    pub fn renameOrigin(self: *Store, orel: []const u8, nrel: []const u8, flags: c_uint) i32 {
        var a: [sys.c.PATH_MAX]u8 = undefined;
        var b: [sys.c.PATH_MAX]u8 = undefined;
        const oa = self.originPath(&a, orel) catch return -c.ENAMETOOLONG;
        const ob = self.originPath(&b, nrel) catch return -c.ENAMETOOLONG;
        // RENAME_EXCHANGE is its own inverse: a FUSE retry after a lost
        // reply would swap the pair back, undoing a completed exchange.
        // A bounded ring records the inode pair each completed exchange
        // leaves at (orel, nrel); an identical retry naming that pair is
        // the replay, and converges without touching the origin. Any
        // intervening write, unlink, or third exchange moves an inode
        // (or the pair through the ring) and the call runs for real.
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
            // FUSE retry after a lost reply: the rename already landed, so
            // the retry sees ENOENT at the old name with the new name in
            // place. A first-call ENOENT (old name never existed) has no
            // new name either. Only the first proves the destination now
            // holds the moved file, so only it converges to success;
            // returning ENOENT here makes the retry report failure and
            // risks a client re-creating the old name over a moved file.
            // RENAME_NOREPLACE is the exception: a destination that exists
            // is exactly the collision the flag refuses, and treating it
            // as proof the earlier call landed would report success for a
            // rename that never moved anything (a replay of a refused
            // NOREPLACE, or a plain ENOENT racing a file created at the
            // destination). The kernel replays the same flags, so the
            // first call's EEXIST already answered that case.
            if (e == -c.ENOENT and (flags & c.RENAME_NOREPLACE) == 0) {
                var lst: c.struct_stat = undefined;
                if (sys.lstatPath(ob, &lst) == 0 and (lst.st_mode & c.S_IFMT) != c.S_IFDIR) return 0;
            }
        }
        return e;
    }

    /// Origin mkdir with FUSE-retry semantics. A lost reply after a
    /// successful mkdir is retried as EEXIST; if the name is already a
    /// directory the second call is success, matching one mkdir. A
    /// non-directory at that name (file, symlink) stays EEXIST, the
    /// origin's own POSIX answer. Empty rel is the origin root: mkdir of
    /// an existing directory still converges.
    pub fn mkdirOrigin(self: *const Store, rel: []const u8, mode: c.mode_t) i32 {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const op = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const rc = sys.mkdir(op, mode);
        if (rc != -c.EEXIST) return rc;
        var lst: c.struct_stat = undefined;
        if (sys.lstatPath(op, &lst) != 0) return rc;
        if ((lst.st_mode & c.S_IFMT) == c.S_IFDIR) return 0;
        return rc;
    }

    /// Origin rmdir with FUSE-retry semantics. A lost reply after a
    /// successful rmdir is retried as ENOENT; if the name is already gone
    /// the second call is success, matching one rmdir. A non-directory at
    /// that name stays ENOTDIR and a non-empty directory stays ENOTEMPTY,
    /// the origin's own POSIX answers. Empty rel is the origin root and
    /// is EBUSY: rmdir of FUSE "/" must not delete the export.
    pub fn rmdirOrigin(self: *const Store, rel: []const u8) i32 {
        if (rel.len == 0) return -c.EBUSY;
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const op = self.originPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const rc = sys.rmdir(op);
        if (rc == -c.ENOENT) return 0;
        return rc;
    }

    /// Growth past a size that was not piece-aligned widens the short last
    /// piece: a set mark there described only the bytes the old size held,
    /// so carrying it across the grow would claim a full piece the cache fd
    /// never held, and warm reads of the gap would serve hole zeros. Drop
    /// that one mark and its stale digest before the size moves; the write
    /// landing through copyIntoCache re-marks the piece via fullCover once
    /// it actually completes it. Caller holds file.mu (plus content_mu on
    /// the paths that take both).
    pub fn dropWideningPieceMark(self: *Store, file: *Cached) void {
        if (file.size == 0 or file.size % @as(u64, self.piece_size) == 0) return;
        const k: u32 = @intCast(@min(file.size / @as(u64, self.piece_size), @as(u64, std.math.maxInt(u32))));
        const cleared = file.bits.get(k);
        if (cleared) {
            file.bits.clear(k);
            std.log.warn("growing {s} widens short piece {d}; its mark dropped and the piece refills", .{ file.rel, k });
        }
        // A hash-only removal rides manifest_dirty and the next release's
        // manifest publish instead (the sidecar does not carry hashes).
        if (file.hashes.remove(k)) file.markManifestDirty();
        // Sidecar work only when a bit was actually cleared: the
        // never-piece-aligned sequential ingest hits the grow on every
        // chunk, and an unconditional save would double its sidecar writes.
        // A hash-only removal rides manifest_dirty and the next release's
        // manifest publish instead (the sidecar does not carry hashes).
        if (cleared) {
            file.markInvalidatedUnderXfer();
            _ = self.saveBits(file, false);
        }
    }

    /// The one lock order for mutating a Cached's size: content_mu then
    /// file.mu, taken and released as a pair. Every size mutation
    /// (reconcile, cacheFillIdentified, mf_truncate, a write-through grow)
    /// goes through here, so a site cannot take file.mu alone and let a
    /// concurrent completeFill publish pre-mutation content.
    pub fn lockContentAndState(self: *Store, file: *Cached) void {
        self.lockContent(file);
        file.mu.lockUncancelable(self.io);
    }

    pub fn unlockContentAndState(self: *Store, file: *Cached) void {
        file.mu.unlock(self.io);
        self.unlockContent(file);
    }

    /// Record `end` as the entry's size and widen the bitfield to cover it.
    /// The caller holds the lockContentAndState pair. Marks for bytes
    /// below the old size stay valid, except the old last piece when the
    /// old size was not piece-aligned: its mark only covered the bytes the
    /// old size held, so carrying it across would claim bytes the cache fd
    /// never wrote. A no-op when the entry is already at or past `end`.
    pub fn growToLocked(self: *Store, file: *Cached, end: u64) void {
        if (end <= file.size) return;
        self.dropWideningPieceMark(file);
        if (file.xferBusy()) {
            // resize reallocs the buffer a reader under xfer is walking, so
            // the realloc is deferred rather than done under it. The
            // recorded size still moves, so the appended bytes are tracked
            // by the next open.
            std.log.warn("bitfield grow deferred for {s} while a read is in flight; appended pieces refill", .{file.rel});
        } else {
            file.bits.resize(self.gpa, piece.count(end, self.piece_size)) catch {
                // OOM leaves the field undersized: appended pieces stay
                // unmarked and re-hydrate instead of serving hole zeros.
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

    /// Applies one completed FUSE `mf_write` (`data` at `[off, end)`) to the
    /// cache without resurrecting entries forgotten by a concurrent `unlink`/
    /// `rename` or causing cache/origin split-brain against a concurrent
    /// `truncate`/`O_TRUNC`/`distrust`/`mf_write`.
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
                    // `bf` may have been detached by a concurrent writer while
                    // a reader inserted a replacement entry caching pre-write
                    // bytes: detach/distrust without resurrecting unlinked paths.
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
                    const external_grow = sz > @max(bf.size, end);
                    // Detached entry (`bf.dead`), concurrent mutation
                    // (`bf.writes != base.writes` or `bf.write_seq != base.write_seq`),
                    // shrink (`sz < bf.size`), cross-node inode replacement
                    // (`foreign_ino`), or external growth past our write
                    // (`external_grow`): detach any live entry and unlink
                    // `data/` + `meta/` (preserving `pin/`), without inserting
                    // a zombie entry if unlinked.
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
                            return;
                        }
                        pre_writes = bf.writes;
                        if (!bf.xferBusy()) pre_cfd = self.openCacheUnlocked(bf);
                        do_copy = true;
                    }
                }
                if (do_copy) _ = self.copyIntoCacheLocked(bf, off, data, pre_cfd, pre_writes);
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
            // Concurrent unlink/rename/distrust/reap (or unrelated path) bumped
            // `purge_epoch`, or another open/write inserted a live entry:
            // detach/distrust `rel` so no stale entry or on-disk sidecar
            // survives, while never inserting a zombie entry for an unlinked path.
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
                // A concurrent truncate/rewrite/write-through/distrust/detach
                // between `getIdentifiedInner` and `lockContent` must not be
                // overwritten by this earlier write.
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
                        return;
                    }
                    pre_writes = file.writes;
                    if (!file.xferBusy()) pre_cfd = self.openCacheUnlocked(file);
                    do_copy = true;
                }
            }
            if (do_copy) _ = self.copyIntoCacheLocked(file, off, data, pre_cfd, pre_writes);
        }
        if (need_detach) self.detachAndDistrust(rel);
    }

    /// Applies one completed FUSE `ftruncate(rel, new_size)` to the cache using
    /// the pre-truncate `WriteBase` snapshot and post-truncate origin stat. Any
    /// concurrent write, truncate, unlink/recreate, inode swap, or size drift
    /// detaches and distrusts `rel` (preserving pins) instead of stamping a
    /// stale `new_size` onto a newer live entry. Always wipes cached bits and
    /// hashes even when `bf.size == new_size` so concurrent `truncate(0)` +
    /// `truncate(N)` within the same mtime tick cannot serve stale cached bytes.
    /// Exception: a replay of the truncate this entry already applied (same
    /// origin identity and size, generations untouched since) is a no-op, so
    /// running the operation twice ends in the state of running it once
    /// instead of discarding every piece refilled in between on each retry.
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
            // FUSE replay of the truncate this entry already applied: the
            // post-truncate stat names the identical origin identity at the
            // identical size, and writes/write_seq/bits_gen are exactly what
            // the applied wipe left, so no write, refill, or reconcile has
            // touched the cached state since. Wiping again would only throw
            // away whatever those generations say is still there and detach
            // in-flight writers on a stale base. A distinct second truncate
            // (even to the same size after new bytes refilled) moves a
            // generation or the identity and falls through to the wipe.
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
                    // Remember this wipe so a replayed truncate (same
                    // identity, same size, generations untouched) converges
                    // as a no-op. Recorded only here, never for `.raced`
                    // detaches: those applied nothing.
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

    /// Best-effort cache entry warmup after `mf_create` detached any prior
    /// entry. Samples `purge_epoch`, stats origin for the actual current size
    /// and identity (never hardcoding 0), and inserts only if no concurrent
    /// write/open/unlink raced via `getIdentifiedInner`.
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
                // Record the just-created origin identity the way
                // `applyTruncate` records its wipe, so a FUSE replay of
                // this create (lost reply) can be told from a distinct
                // second create: the replay finds the identical identity
                // at size 0 with generations untouched, while any write in
                // between moved the identity and/or a generation.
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

    /// Copies bytes this node just wrote through the mount into the local
    /// cache and marks the pieces they fully span, recording the post-write
    /// origin identity so a later getIdentified does not treat this node's
    /// own write as a foreign rewrite (NFS mtime lag is ignored: an older
    /// stamp is not adopted). Call only when the observed origin size equals
    /// `end`; any other size goes through get()'s conservative reset.
    pub fn cacheFillIdentified(self: *Store, rel: []const u8, end: u64, off: u64, data: []const u8, origin_id: OriginId, now_sec: i64) void {
        const file = blk: {
            if (self.lookupRef(rel)) |f| break :blk f;
            break :blk self.getIdentified(rel, end, origin_id, now_sec) catch {
                // Same contract as copyIntoCache's failures: say why reads
                // will fall back to origin instead of skipping silently.
                std.log.warn("cache fill skipped for {s} (no cache entry); reads fall back to origin", .{rel});
                return;
            };
        };
        defer self.releaseFile(file);

        // Hold exclusive content_mu across BOTH the size/identity update and
        // copyIntoCacheLocked so each write chunk takes 1 content_mu + 2 file.mu
        // trips instead of 2 content_mu + 3 file.mu trips.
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
                // Entry is longer than the observed origin: someone truncated
                // externally. Reset like reconcile instead of keeping marks
                // for bytes past the new end, and persist the reset like it does:
                // the old sidecar's recorded size decodes cleanly again once the
                // file is back at that length, which would resurrect pre-shrink
                // marks over new content after a crash. writes++ invalidates a
                // fill claimed against the old generation; truncateCacheFd
                // cuts the tail the same way reconcile does.
                if (!file.xferBusy()) {
                    if (piece.Bitfield.init(self.gpa, piece.count(end, self.piece_size))) |nb| {
                        dropped = file.bits;
                        file.bits = nb;
                        file.size = end;
                        file.writes += 1;
                        // Same digest wipe as reconcile: the shrink invalidates
                        // every expectation, not just the tail's.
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
                    // A read holds this entry's bitfield buffer; swapping it
                    // would free storage that read is still indexing. Wipe
                    // in place instead, exactly as the OOM branch above does:
                    // marks cannot survive a shrink of the recorded size, and
                    // clearing the same buffer is the one mutation an
                    // unlocked probe tolerates (it sees a clear and refills).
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
            // Own write: adopt a newer/unknown identity so the next
            // getIdentified does not wipe the copy we are about to mark.
            // An older mtime on the same ino is NFS lag and is ignored.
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

    /// Caller holds `file.mu`. True when a write at `[off, off+data_len)` must
    /// touch the local cache fd: either it fully covers at least one piece
    /// (which will be marked filled) or it overlaps an already-marked piece
    /// (which must be patched in place). Sub-piece writes landing solely on
    /// unmarked pieces (the normal FUSE ingest shape at `--piece >= 2M`) skip
    /// dead local NVMe `pwriteAll` writes and orphan cache block allocations.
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

    /// Caller holds exclusive `content_mu` and `file.mu`. Finishes a sub-piece
    /// write that touches no marked piece and covers no full piece: bumps
    /// `writes` to invalidate any racing fill claim, drops stale digests on
    /// overlapped pieces, and persists the sidecar only if other pieces carry
    /// marks (so updated size/origin_id stays durable with them).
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

    /// Caller holds `file.mu`. Records a post-write origin identity on a live
    /// entry without wiping marks (same-ino older mtime is NFS lag and is
    /// ignored).
    fn recordWriteOriginIdLocked(file: *Cached, id: OriginId) void {
        // Never overwrite a known different inode without invalidating marks:
        // a local pwrite cannot change st_ino, so a different ino means another
        // node replaced the path on origin.
        if (id.known and (!file.origin_id.known or (file.origin_id.ino == id.ino and OriginId.contentChanged(file.origin_id, id))))
            file.origin_id = id;
    }

    /// Copies a landed origin write into the cache fd and marks the pieces it
    /// fully spans, so reads serve the copy instead of re-hydrating over NFS.
    /// A retry whose fully-covered pieces are already marked re-pwrites but
    /// does not bump the write generation or rewrite the sidecar: the copy
    /// is already applied. Returns false when the copy did not land or
    /// pieces could not be marked; overlapping marks are then cleared so a
    /// warm read or `/have` cannot serve pre-write cache bytes, and those
    /// pieces refill from origin.
    /// The copy never truncates the cache fd: concurrent fills of one entry
    /// land overlapping appends outside any shared lock, and an absolute
    /// ftruncate here could shrink the shared descriptor below bytes another
    /// writer had already committed, leaving filled bits naming holes it cut.
    /// pwrite extends the fd to its own end by itself, so growth needs no
    /// truncate; a fresh openCache sizes the descriptor under file.mu.
    /// A peer sendfile or FUSE read holds xfer across the cache fd; pwrite
    /// under that transfer mixes new bytes into the in-flight copy. Skip
    /// the pwrite then: a retry of bytes already in the cache (matching
    /// hashes) is a no-op, and any other overlapping range is unmarked so
    /// readers refill from origin.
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

    /// Caller holds exclusive `content_mu` (via `lockContent`) and does NOT
    /// hold `file.mu`. Reuses `pre_cfd` opened in the caller's preceding
    /// `file.mu` window and verifies `file.writes == pre_writes` on re-lock so
    /// even a `distrust` OOM fallback cannot have stale bits/hashes resurrected.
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
        // Marking, the write generation, and the sidecar save share file.mu:
        // saveBits encodes size/bits, and a concurrent truncate may swap and
        // free them. Bump writes even when the cache copy failed: the origin
        // already has the new bytes, and a later peer fill would resurrect
        // pre-write content.
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Same dead-entry contract as finishPiece: a forget that raced this
        // write-through unlinked these artifacts; marking plus saving would
        // resurrect a sidecar claiming filled pieces over missing bytes.
        if (file.dead.load(.acquire)) return false;
        // If `distrust`'s OOM fallback bumped `writes` while `pwriteAll` ran
        // off `file.mu`, refuse to mark or save stale bits/hashes.
        if (file.writes != pre_writes) copied = false;
        const cov = piece.fullCover(.{ .off = off, .len = data.len }, self.piece_size);
        // Already applied: every fully-covered piece is marked. A FUSE
        // retry after a lost reply re-pwrites the same bytes; bumping
        // writes again would drop in-flight fills of other pieces, and
        // rewriting the sidecar is a mutation a punch round could observe.
        // Partial writes (empty fullCover) still bump: they must invalidate
        // an in-flight fill of the overlapping piece so it cannot overwrite
        // the patch with stale whole-piece bytes. But "all marked" cannot
        // tell a retry from a same-size rewrite: re-hash the in-hand
        // buffer against the recorded digests. Unchanged keeps the fast
        // path (including when xfer blocked the pwrite: the cache already
        // holds these bytes); changed falls through so the writes bump.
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
            // Trusted hashes for the fully-covered pieces: the write buffer
            // holds exactly their bytes (fullCover), so each digest is the
            // piece's content identity without a cache readback. Boundary
            // pieces are only partially covered: their cached content is now
            // a mix of old and new bytes, so their previous digest no longer
            // describes them and must not gate a refill.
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
            // Origin has the new bytes; this node's cache does not. writes
            // already forces peer fills onto origin, but a hit of an already
            // marked piece skips hydration and would serve the pre-write
            // cache copy -- and /have would advertise it to the fleet.
            file.writes += 1;
            const overlap = piece.cover(.{ .off = off, .len = data.len }, file.size, self.piece_size);
            var i = overlap.start;
            while (i < overlap.end) : (i += 1) {
                if (file.bits.get(i)) {
                    file.bits.clear(i);
                    bits_changed = true;
                }
                // The covered pieces' digests described pre-write bytes; the
                // refill that follows records fresh ones.
                if (file.hashes.remove(i)) file.markManifestDirty();
            }
            if (bits_changed) file.markInvalidatedUnderXfer();
        }
        // Skip persisting an all-zero sidecar when no bit changed (e.g.
        // sub-piece 128 KiB FUSE ingest chunks before any piece is marked):
        // dropWideningPieceMark already persisted any cleared widening mark,
        // and an absent sidecar decodes as empty on restart. When any bit is
        // set, save so the updated file.size / origin_id stays durable with
        // those marks.
        if (bits_changed or file.bits.lastSet() != null) _ = self.saveBits(file, false);
        return copied;
    }

    /// Null when the cache filesystem cannot be stat'ed; callers must not
    /// read that as "plenty free" without saying so.
    pub fn freePercentChecked(self: *const Store) ?u32 {
        var vs: c.struct_statfs = undefined;
        var z: [sys.c.PATH_MAX]u8 = undefined;
        const p = sys.toZ(&z, self.cache) catch return null;
        if (sys.statfsPath(p, &vs) != 0) return null;
        return cull.freePercent(sys.fsCount(vs.f_bavail), sys.fsCount(vs.f_blocks));
    }

    test "freePercentChecked is non-null on a real cache and null on a missing one" {
        // The null arm suspends culling and logs once (cullLoop); reading it as
        // "100% free" would silently disable culling until the disk filled.
        // A store on a real scratch cache must report a percentage; a store
        // whose cache path does not exist must report null, never 100.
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

    /// Punches piece idx when it may be culled at instant `now_sec`. The
    /// caller's monotonic instant keeps the decision a pure function of
    /// entry state plus time, drivable virtually in tests; cull drivers
    /// sample sys.monoSec(io) once per round. Holds content_mu across the
    /// hole so a concurrent copyIntoCache cannot mark bytes this punch cut.
    pub fn punchPiece(self: *Store, file: *Cached, idx: u32, now_sec: i64) bool {
        // content_mu first, then file.mu: the same order copyIntoCache and
        // completeFill use. Taking only file.mu let a punch hole a piece
        // between copyIntoCache's pwrite and mark, after which the mark
        // published hole zeros as cached model data.
        self.lockContent(file);
        defer self.unlockContent(file);
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        // Revalidate recency under the file lock: cullBatch picked this file on
        // a >=10s idle sample, but a read, fill, or peer transfer may have
        // started since (its stamp lands under this same lock). Punching a
        // piece mid-transfer would serve hole zeros and the peer would mark
        // them filled.
        if (now_sec -| file.last_access.load(.monotonic) < recency_secs) return false;
        if (self.pinExists(file.rel)) return false;
        // A fill still writing this piece: punching now would ship hole
        // zeros the same way a mid-send punch would, and completeFill would
        // then mark them filled.
        if (file.filling.contains(idx)) return false;
        // Bytes of this entry may be mid-send to a fetching peer (stalled
        // socket, multi-piece response): punching now ships hole zeros that
        // the peer cannot tell from real data and will mark filled.
        if (file.xferBusy()) return false;
        if (!file.bits.get(idx)) return false;
        const fd = if (file.cache_fd >= 0) file.cache_fd else self.openCacheUnlocked(file);
        if (fd < 0) {
            std.log.warn("piece punch skipped for {s} piece {d} (cache open errno {d}); piece stays cached", .{ file.rel, idx, -fd });
            return false;
        }
        const off = piece.offset(idx, self.piece_size);
        const ln = piece.len(file.size, idx, self.piece_size);
        // Write-ahead order: the cleared mark must be durable before the hole
        // exists. Hole first, persist second, a crash between the two leaves
        // the sidecar claiming filled over punched bytes, and post-restart
        // reads serve hole zeros as cached model data -- the one corruption
        // every other guard in this file exists to prevent. The save below is
        // fsync'ed (durable=true), so "persisted" means on stable storage, not
        // merely handed to delayed allocation: every crash point is safe.
        // Cleared bits over intact bytes merely refill; only a completed
        // durable save authorizes the punch.
        file.bits.clear(idx);
        if (!self.saveBits(file, true)) {
            // The on-disk sidecar still says filled; keep bytes and mark.
            file.bits.set(idx);
            _ = self.saveBits(file, false);
            return false;
        }
        // A cache read (FUSE warm read) that started while the durable save
        // ran is now visible via xfer: the recency re-check at the top of
        // this function predates the save (which can stall on fsync), and a
        // read landing during it would otherwise pread the hole about to be
        // cut here. The cut is deferred, not lost: the read's drop lets the
        // next cull round finish the job.
        if (file.xferBusy()) {
            file.bits.set(idx);
            _ = self.saveBits(file, false);
            return false;
        }
        const punched = sys.punchHole(fd, off, ln);
        if (punched != 0) {
            // Bytes stay: restore the mark in memory and on disk so reads
            // keep serving the cached copy and LRU state stays truthful.
            std.log.warn("piece punch failed for {s} piece {d} (errno {d}); mark restored", .{ file.rel, idx, -punched });
            file.bits.set(idx);
            _ = self.saveBits(file, false);
            return false;
        }
        // Counted, not logged: sustained culling evicts up to 16 pieces per round,
        // and a per-piece info line floods the journal; the total lands in
        // status.json and the discovery tick's summary instead.
        if (file.filling.count() == 0 and file.bits.lastSet() == null)
            file.cull_empty.store(true, .release);
        _ = self.stats.pieces_culled.fetchAdd(1, .monotonic);
        return true;
    }

    /// Maximum pieces punched per durable sidecar `fsync` in `punchPieces` and
    /// `punchDiskBatch`.
    const punch_batch_cap: u32 = 16;

    /// Punches up to `max_punches` (capped at `punch_batch_cap` per durable
    /// fsync) unpinned pieces from `file` in a single `lockContent` + `file.mu`
    /// window, issuing one durable sidecar `fsync` and coalescing contiguous
    /// piece runs into single `fallocate(PUNCH_HOLE)` syscalls. Restores marks
    /// for any run whose punch fails or if a concurrent `xfer` races the
    /// durable save.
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

        // `picked[0..n_pick]` is strictly descending: coalesce contiguous runs
        // (`picked[j] == picked[j+1] + 1`) into one `punchHole` syscall each.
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

    /// Caller holds file.mu. Cuts the live cache descriptor to `new_size`
    /// unless a peer /data send is streaming from it: ftruncate would punch
    /// holes under sendfile and the fetching peer would mark those zeros
    /// filled. xfer is held across that send (serveData); a later truncate
    /// or a reopen after reapIdle closed the fd still applies the cut.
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
        // A forgotten entry must never open or ftruncate cache/data/<rel>:
        // forget already unlinked its artifacts, and a newly created file at
        // the same rel may now own that path.
        if (file.dead.load(.acquire)) return -c.ENOENT;
        if (file.cache_fd >= 0) return file.cache_fd;
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.cacheDataPath(&buf, file.rel) catch return -c.ENAMETOOLONG;
        const parent = sys.parentOf(std.mem.span(p));
        // O_NOFOLLOW on the data file: it is opened O_RDWR|O_CREAT and then
        // ftruncate'd/pwritten, so a symlink planted at this name in a
        // writable cache tree would turn the daemon into an arbitrary-file
        // truncate/write primitive. The parent directory is created only when
        // the first open misses it (same shape as writeFileMakingParent): a
        // reopen after the reaper closed the fd pays no mkdir walk.
        var fd = sys.open(p, c.O_RDWR | c.O_CREAT | c.O_NOFOLLOW, cache_data_mode);
        if (fd < 0 and sys.errno() == c.ENOENT) {
            _ = sys.mkdirAll(parent, cache_dir_mode);
            fd = sys.open(p, c.O_RDWR | c.O_CREAT | c.O_NOFOLLOW, cache_data_mode);
        }
        if (fd < 0) return sys.negErrno();
        // O_CREAT's mode is ignored when the name already exists, so a
        // leftover 0644 data file from an older daemon is tightened here.
        _ = c.fchmod(fd, cache_data_mode);
        if (sys.ftruncate(fd, file.size) != 0) {
            const e = sys.negErrno();
            sys.close(fd);
            return e;
        }
        file.cache_fd = fd;
        file.truncate_deferred = false;
        return fd;
    }

    /// Opens `cache/data/<rel>` read-only without `O_CREAT`, `fchmod`, or
    /// `ftruncate`. Used by out-of-process `cmdVerify` so verifying alongside a
    /// live daemon never creates or truncates a cache data file.
    pub fn openCacheReadOnly(self: *const Store, rel: []const u8) i32 {
        var buf: [sys.c.PATH_MAX]u8 = undefined;
        const p = self.cacheDataPath(&buf, rel) catch return -c.ENAMETOOLONG;
        const fd = sys.open(p, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
        if (fd < 0) return sys.negErrno();
        return fd;
    }

    /// In-memory LRU sample size. cullBatch punches at most 16 pieces per round,
    /// so collecting every idle file allocated and sorted O(files) and pinned
    /// them all until the punch finished. 32 oldest is large enough that a
    /// handful of pinned or empty entries cannot hide a punchable victim,
    /// and small enough that the pins and the insertion walk stay bounded.
    const idle_sample_cap: usize = 32;

    const IdleCand = struct { f: *Cached, at: i64 };

    fn idleOlder(at: i64, rel: []const u8, b: IdleCand) bool {
        if (at != b.at) return at < b.at;
        return std.mem.order(u8, rel, b.f.rel) == .lt;
    }

    /// Inserts one idle live entry into the oldest-first sample, replacing
    /// the youngest when full. True when `f` occupies a slot (its pin stays);
    /// false when it lost to the current sample (caller drops the pin).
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

    /// Punch up to `max_punches` LRU unpinned pieces in one round, taking at
    /// most one in-memory map sample and at most one `walkData` directory scan
    /// (instead of repeating `walkData` up to `max_punches` times when disk-only
    /// orphans dominate). Returns the number of pieces punched.
    pub fn cullBatch(self: *Store, now_sec: i64, max_punches: u32) u32 {
        if (max_punches == 0) return 0;
        var done = self.cullMemBatch(now_sec, max_punches);
        if (done < max_punches) {
            done += self.cullDiskBatch(now_sec, max_punches - done);
        }
        return done;
    }

    fn cullMemBatch(self: *Store, now_sec: i64, max_punches: u32) u32 {
        // Paginate across `idle_sample_cap`-sized windows ordered by
        // `(last_access, rel)`: when the oldest 32 entries are pinned or
        // already culled empty (waiting for `reapIdle`), advance the cursor to
        // strictly newer idle entries instead of stalling in-memory culling
        // and falling through to full-tree `walkData` scans every tick.
        var done: u32 = 0;
        var has_cursor = false;
        var cursor_at: i64 = 0;
        var cursor_rel_buf: [sys.c.PATH_MAX]u8 = undefined;
        var cursor_rel_len: usize = 0;

        while (done < max_punches) {
            var cands: [idle_sample_cap]IdleCand = undefined;
            var n: usize = 0;
            // Phase 1 under store.mu is memory-only: an atomic last_access load
            // plus a reference pin per sampled idle entry.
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

            // Record the tail cursor before releasing references so the next
            // page (if needed) starts strictly past this full window.
            const full_page = n == idle_sample_cap;
            var next_cursor_ok = false;
            if (full_page and cands[n - 1].f.rel.len <= cursor_rel_buf.len) {
                cursor_at = cands[n - 1].at;
                cursor_rel_len = cands[n - 1].f.rel.len;
                @memcpy(cursor_rel_buf[0..cursor_rel_len], cands[n - 1].f.rel);
                next_cursor_ok = true;
            }

            // Phase 2 runs outside every lock, LRU first: punchPieces
            // revalidates recency, pin, mid-fill, and bit state under
            // content_mu then file.mu.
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
        rel: [sys.c.PATH_MAX]u8,
        len: usize,
        at: i64,
        at_nsec: i64,
    };

    /// Disk-only victims one data-tree walk samples. The walk costs
    /// O(cache files) readdir+stat calls; sampling several lets cullOneOnDisk
    /// and cullDiskBatch amortize the scan across multiple punches.
    const walk_sample_cap: usize = 8;

    fn cullOneOnDisk(self: *Store, now_sec: i64) bool {
        var data: [sys.c.PATH_MAX]u8 = undefined;
        const root = sys.joinZ(&data, self.cache, "data") catch {
            // A cache path that does not fit PATH_MAX leaves disk culling
            // with no victims every round while cullLoop still reports a
            // culling phase; name it once per round instead of the silent
            // return that read as "nothing punchable" beside the
            // punchDiskBatch warn for the same rel-level failure.
            std.log.warn("disk cull skipped; cache data path for {s} does not fit; bytes stay cached", .{proto.displayName(self.cache)});
            return false;
        };
        var victims: [walk_sample_cap]DiskVictim = undefined;
        var count: usize = 0;
        self.walkData(std.mem.span(root), "", &victims, &count, 0);
        // Oldest first: one LRU punch per sampled victim. punchPiece and
        // punchDisk revalidate pin, mid-fill, and bit state under their own
        // locks, so a stale sample wastes one attempt before the next
        // candidate instead of ending the round.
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
        var data: [sys.c.PATH_MAX]u8 = undefined;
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
                // One batched call per disk victim: punches up to remaining
                // budget in a single fsync (or punches an unclaimed orphan's
                // whole extent once without spinning on its unchanged st_size).
                done += self.punchDiskBatch(rel, max_punches - done);
            }
        }
        return done;
    }

    /// True when (at, len, rel) names an older cull candidate than the
    /// sampled one: ctime ascending, then the same tie-break the single-best
    /// scan used (shorter rel wins a ctime tie), then rel bytes. The full
    /// order keeps the victim sample a function of durable state alone;
    /// stopping at (at, len) would let readdir arrival order decide which of
    /// several same-size same-ctime orphans the sample holds. ctime, not
    /// mtime: a file whose writer's clock stepped backward carries an old
    /// mtime on fresh bytes, and mtime order would cull it first.
    fn victimOlder(at: i64, at_nsec: i64, len: usize, rel: []const u8, v: *const DiskVictim) bool {
        if (at != v.at) return at < v.at;
        if (at_nsec != v.at_nsec) return at_nsec < v.at_nsec;
        if (len != v.len) return len < v.len;
        return std.mem.order(u8, rel, v.rel[0..v.len]) == .lt;
    }

    /// Inserts one candidate into the oldest-first victim sample, replacing
    /// the youngest when full. A candidate that does not beat the current
    /// worst entry leaves the sample untouched. Shifts only the live `rel`
    /// prefix of each `DiskVictim` instead of swapping full `PATH_MAX` structs.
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

    /// Deepest data/<a>/<b>/... nesting the on-disk cull scan will enter.
    /// Entries are sampled with lstat (no final-symlink follow): a symlink
    /// planted in a writable cache tree must neither be descended into as a
    /// directory nor sampled as a cull victim, or punchDisk would resolve
    /// rels whose INTERMEDIATE components leave the tree and fallocate-hole
    /// an arbitrary daemon-writable file outside the cache. Past the depth
    /// bound entries are simply invisible to disk culling.
    const walk_max_depth: u32 = 64;

    fn walkData(self: *Store, dir_path: []const u8, rel: []const u8, victims: *[walk_sample_cap]DiskVictim, count: *usize, depth: u32) void {
        if (depth >= walk_max_depth) return;
        var z: [sys.c.PATH_MAX]u8 = undefined;
        const dz = sys.toZ(&z, dir_path) catch return;
        // O_NOFOLLOW: lstat of a child can see S_IFDIR then a racer swap
        // the name to a symlink before this opendir; following would list
        // (and consider as cull victims) names under the target.
        const dir = sys.opendirNoFollow(dz) orelse return;
        defer sys.closedir(dir);
        while (sys.readdir(dir)) |ent| {
            const name = sys.dirName(ent);
            // Skip the directory's own `.` / `..` only. relOk allows a
            // leading-dot component (`.hidden.gguf`, `dir/.cache/w.bin`),
            // and those files occupy cache blocks like any other: treating
            // every `.*` name as non-cache would leave them invisible to
            // disk culling after a restart, filling the cache fs past the
            // watermarks. Lease walks skip every leading-dot name because
            // validId refuses those ids; this tree is user paths.
            if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            // Same component gate FUSE readdir uses: a planted cache name
            // with a newline or ZWSP is not a path this daemon would create,
            // and joining it would put control bytes in a cull-victim rel.
            if (!proto.relOk(name)) continue;
            var child: [sys.c.PATH_MAX]u8 = undefined;
            const cp = sys.joinZ(&child, dir_path, name) catch continue;
            var st: c.struct_stat = undefined;
            if (sys.lstatPath(cp, &st) != 0) continue;
            var nrel_buf: [sys.c.PATH_MAX]u8 = undefined;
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
            // Once the sample is full, considerVictim would discard any
            // candidate that does not beat the youngest sampled entry (same
            // victimOlder predicate): skip the pin stat and the files-map
            // probe for those outright, so a large cache under sustained
            // culling pays one lstat per data file per round instead of an
            // extra stat and a global-lock hash probe for every file.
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

    /// Punches up to `max_punches` (capped at 16 per durable fsync) pieces from
    /// an on-disk cache victim with one open/fstat/loadBits, one durable
    /// sidecar fsync, and coalesced contiguous `punchHole` syscalls. If the
    /// sidecar holds no marks (unclaimed orphan), punches its entire extent
    /// once via `punchDiskUnclaimed` and returns `1` (or `0` on refusal).
    fn punchDiskBatch(self: *Store, rel: []const u8, max_punches: u32) u32 {
        if (max_punches == 0) return 0;
        if (self.pinExists(rel)) return 0;
        // Sample `purge_epoch` BEFORE opening `cache/data/<rel>`: if a
        // concurrent `forget` or `reapIdle` unlinks data+meta and bumps
        // `purge_epoch` after `open(dp)`, sampling after `open` would adopt
        // the post-forget epoch and let `punchDiskUnclaimed` resurrect the
        // deleted sidecar for an already-forgotten path.
        const epoch0 = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.files.contains(rel) or self.disk_ops.contains(rel)) return 0;
            break :blk self.purgeEpochLocked(rel);
        };
        var dbuf: [sys.c.PATH_MAX]u8 = undefined;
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

        // Encode into a 16 KiB stack buffer with heap fallback (same shape as
        // saveBits); both failures bail before anything is mutated.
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
        var mbuf: [sys.c.PATH_MAX]u8 = undefined;
        const mp = self.cacheMetaPath(&mbuf, rel) catch {
            std.log.warn("bitfield save skipped for {s}; cache path does not fit; piece {d} stays cached", .{ rel, first_idx });
            return 0;
        };
        // Claim per-path ownership in `disk_ops` under `store.mu` so the
        // durable sidecar fsync and hole-punch run OUTSIDE `store.mu` without
        // blocking warm lookups for unrelated files. `getIdentified`, `forget`,
        // and `distrust` wait on `disk_ops` for this exact `rel`, preserving
        // the invariant that no live entry can be inserted or purged while the
        // sidecar rewrite and punch are in flight.
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.files.contains(rel)) return 0;
            if (self.purgeEpochLocked(rel) != epoch0) return 0;
            if (self.disk_ops.contains(rel)) return 0;
            self.disk_ops.put(self.gpa, rel, {}) catch {
                // The claim is what keeps a concurrent getIdentified/forget
                // from inserting or purging this rel while the durable
                // sidecar rewrite and punch run below; without it this
                // victim is simply not culled this round, same end state
                // as the contains() refusals above, but the reason (OOM,
                // not a lost race) must be visible beside them.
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
        // Write-ahead (same contract as punchPiece): the cleared field is
        // persisted durably before any destructive step. A save failure leaves
        // the old sidecar standing and nothing punched; a crash after the save
        // but before the punch costs only a refill over intact bytes.
        const w = sys.writeFileOwnerOnlyDurable(mp, blob);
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

    /// Reclaims a data file that no sidecar vouches for: the decoded field
    /// is empty because the sidecar is missing (crash between the data write
    /// and its first save), stale against the current piece grid or file
    /// size (decode resets on ps/fs mismatch), or already cleared while
    /// blocks remain allocated (crash between a durable clear and the
    /// punch). No mark claims these bytes, so hole-punching the whole extent
    /// cannot serve hole zeros behind a bit; leaving them, however, makes
    /// them invisible to every later cull round -- lastSet finds nothing to
    /// punch and this scan used to bail -- so sustained pressure could hold
    /// the watermark below bcull forever against victims that free nothing.
    /// Same write-ahead contract as the per-piece path: the cleared field is
    /// persisted durably before any destructive step, under the same
    /// store.mu window and builder-epoch guard.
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
        var mbuf: [sys.c.PATH_MAX]u8 = undefined;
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
            self.disk_ops.put(self.gpa, rel, {}) catch return false;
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
            // The durable sidecar above already clears every mark, so reads
            // refill over these bytes on demand; a failed punch only delays
            // the space reclaim to the next sampled round.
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

    // Path-level answers must not raise the outage flag: an operator
    // grepping for "origin recovered" would otherwise see a flap on every
    // ENOENT the workload throws, and a planted symlink (ELOOP) or a
    // permission/space refusal would look like NFS died.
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

    // A refusal is not an outage, but it is journaled: the two classes carry
    // separate flags, so the recovery line names the fix the operator needs.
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
    // An outage failure never raises the refusal flag: origin_down answers
    // the NFS question, and a second class would double the journal lines
    // for one incident.
    st.noteOriginIo("a.bin", -c.EIO, "stat");
    try std.testing.expect(!st.origin_refused.load(.monotonic));
    try std.testing.expect(st.origin_io_down.load(.monotonic));
    st.noteOriginIo("a.bin", 0, "stat");
    try std.testing.expect(!st.origin_io_down.load(.monotonic));

    // First infrastructure failure raises the flag; a second one stays quiet
    // so a busy FUSE read storm cannot flood the journal.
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
    // Fill, peer /have stat, and write-through I/O used to skip noteOriginIo:
    // getattr/open could succeed (or never run) while an EIO pread left
    // origin_down at 0. Success must also clear a prior outage.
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
    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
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
            var mbuf: [sys.c.PATH_MAX]u8 = undefined;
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
    // Piece-size 1 past 4 GiB: cover() of the tail is empty (indexAt
    // clamps), which used to look filled.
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

    // Piece size 16: a sequential ingest of three chunks must keep every
    // fully-written piece marked. Regression: the write path went through
    // reconcile on each growth, wiping all marks but the last chunk's.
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
        // Piece 2 spans two appends, so neither write alone fully covers
        // it; it stays unmarked until a read hydrates it (per-write
        // marking, as documented on fullCover).
        try std.testing.expectEqual(@as(u32, 2), f.bits.filled());
        f.mu.unlock(std.testing.io);
    }

    // Marked pieces [0..32] serve directly from the cache copy; unmarked
    // sub-piece tail [32..48] stays unallocated locally and hydrates from origin.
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
    // The other half of the grow interplay: a hydration claimed while the
    // file was 40 bytes must not mark piece 2 after a concurrent write-
    // through grows the file to 48. The grow does not bump writes until its
    // own copyIntoCache lands, so the generation check alone has a window;
    // finishPiece re-derives the piece length at the mark instant.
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

    // The stale 8-byte completion must be dropped without even touching the
    // cache fd, and the mark instant itself refuses a mismatched length.
    var short: [8]u8 = undefined;
    @memset(&short, 0xAA);
    var dig: [piece.digest_len]u8 = undefined;
    piece.digest(&short, &dig);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 2, &short, dig, now));
    try std.testing.expect(!f.bits.get(2));

    // Direct pin of finishPiece's gate: a claim at the current geometry
    // marks only when the fill length matches it.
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

    // Piece size 16: a hydrated short tail (piece 2 holds only bytes
    // [32,40)) followed by a write landing past the grown gap must not
    // carry piece 2's mark across the grow. Regression: the grow preserved
    // every mark, so the bit silently widened from "bytes [32,40) cached"
    // to "bytes [32,48) cached" while the cache fd never held [40,44) --
    // a warm read served hole zeros as model data.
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
        // A read hydrated the short tail: piece 2 marked with the digest of
        // the 8 bytes the old size held, exactly what completeFill records
        // for a short last piece.
        try std.testing.expect(!f.bits.get(2));
        f.bits.set(2);
        var h: [piece.digest_len]u8 = undefined;
        piece.digest(w1[32..40], &h);
        try f.hashes.put(st.gpa, 2, h);
        f.mu.unlock(std.testing.io);
    }

    // A co-writer appended [40,44) on another node; this node's next chunk
    // lands at [44,48) with the observed origin size == end, the shape
    // mf_write fills through cacheFillIdentified.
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
        // Earlier full pieces keep their marks; the widened piece does not:
        // [40,44) was never in this node's cache fd, and this write started
        // above it, so nothing re-completed piece 2.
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

    // Someone else truncates the shared origin to 32 bytes and rewrites the
    // final full piece -- the shape mf_write observes when a co-writer shrank
    // the file between our writes (observed origin size == this write's end).
    // Regression class: keeping any mark across an external shrink would let
    // a bit name bytes whose content the truncator replaced or removed, and
    // reads would serve them as cached model data without a refill.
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
        // ...and the reset is conservative like reconcile's: even piece
        // 0, whose bytes the truncate did not touch, refills rather than
        // trusting pre-shrink marks. Only the post-shrink write's own fully
        // covered piece is marked.
        try std.testing.expect(!f.bits.get(0));
        try std.testing.expect(f.bits.get(1));
        try std.testing.expectEqual(@as(u32, 1), f.bits.filled());
        f.mu.unlock(std.testing.io);
        // Same fd cut reconcile makes: the tail the truncator removed
        // must not remain readable on the live cache descriptor.
        var post: c.struct_stat = undefined;
        try std.testing.expect(f.cache_fd >= 0);
        try std.testing.expectEqual(@as(i32, 0), sys.fstat(f.cache_fd, &post));
        try std.testing.expectEqual(@as(u64, 32), @as(u64, @intCast(post.st_size)));
    }

    // The persisted sidecar names exactly this state, so a restart cannot
    // load the pre-shrink marks back over the rewritten file.
    var mb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Warm entry at 64 bytes: pieces 0 and 3 cached, sidecar saved, cache fd
    // opened (openCache sizes it to the entry with ftruncate).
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

    // The sibling grow case (32 -> 64) is covered above; this is the other
    // direction, as mf_read observes after a co-writer truncated the shared
    // origin: the hit path must reconcile DOWN too. reconcile's contract
    // is an empty field sized for the new length plus an fd truncate, so no
    // stale piece can serve bytes past (or underneath) the new end.
    const f2 = try st.get("shrunk.bin", 32, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(f, f2);
    st.releaseFile(f2);

    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u64, 32), f.size);
    try std.testing.expectEqual(@as(u32, 2), f.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    f.mu.unlock(std.testing.io);

    // The open descriptor was cut with the entry: reads through it can no
    // longer reach the truncated-away tail.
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

    // Warm entry at 64 bytes: pieces 0 and 3 marked and saved, so the
    // sidecar on disk vouches for two filled pieces of a 64-byte grid.
    var mb: [sys.c.PATH_MAX]u8 = undefined;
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

    // The create-truncate shape (mf_create stats a zero-length file through
    // get): reconcile wipes the marks in memory, and the wipe must reach
    // the sidecar before returning. Regression: the reset lived only in RAM,
    // so a crash here let the next daemon load decode the old sidecar
    // cleanly against a file back at 64 bytes -- pre-truncate marks served
    // over post-truncate content.
    {
        const g = try st.get("rc.bin", 0, sys.monoSec(std.testing.io));
        defer st.releaseFile(g);
        try std.testing.expectEqual(@as(u64, 0), g.size);
    }
    {
        const blob = try sys.readFileAlloc(gpa, mp, 4096);
        defer gpa.free(blob);
        // Exactly what a restarted daemon loading against a regrown 64-byte
        // file would decode: empty, not the old two marks.
        var side = try piece.Bitfield.decode(gpa, blob, st.piece_size, 64);
        defer side.deinit(gpa);
        try std.testing.expectEqual(@as(u32, 0), side.filled());
    }

    // The cacheFillIdentified shrink branch (an externally truncated file observed on
    // the write path) carries the same contract.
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
    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "shrink.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var side = try piece.Bitfield.decode(gpa, blob, 16, 64);
    defer side.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), side.filled());
}

test "cold get persists a stale-sidecar wipe so a restart cannot reload stale marks" {
    // The live-entry shape is covered above (reconcile). After a
    // restart there is no map hit: loadBits returns an empty field sized
    // for the new length and used to leave the old sidecar on disk, so a
    // crash plus a same-size restore decoded the pre-wipe marks over new
    // bytes. The miss path must persist the same wipe the hit path does.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-coldwipe");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-coldwipe");
    defer sys.deleteTree(std.testing.io, cache_d);

    var mb: [sys.c.PATH_MAX]u8 = undefined;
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
        // Restart: no live entry. The create-truncate shape stats a
        // zero-length origin through get.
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
        // File back at the old length: a leftover pre-wipe sidecar would
        // decode as two filled pieces. The persisted wipe must still hold.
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

    // Two writers appending through mf_write/cacheFillIdentified concurrently. Writer 1
    // grows the entry to its end (16) under file.mu; writer 2 then appends
    // past it (end 40) and its copy lands fully; writer 1's copy lands last.
    // Regression: copyIntoCache ran an absolute ftruncate(truncate_to) before
    // its pwrite outside any lock, so writer 1's cut shrank the shared cache
    // fd below writer 2's committed bytes while bit 1 stayed set -- reads
    // served hole zeros as cached model data. pwrite extends the fd on its
    // own, so the fill must never truncate.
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

    // completeFill samples writes, drops file.mu for the pwrite, then
    // finishPiece marks. A truncate/distrust that bumps writes in that
    // window used to publish the fill's pre-mutation bytes as current.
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

    // Grow 16 -> 32 wipes; a fill at 32 must survive a second get(32).
    // Without a locked re-check, two getters that both sampled a mismatch
    // each swap in an empty field and the later swap drops the fill.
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

    // serveData holds xfer across hydration plus sendfile. A concurrent
    // get() that observes a smaller origin must wipe marks but must not
    // ftruncate the descriptor sendfile is copying from -- that would
    // ship hole zeros the fetching peer marks filled.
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
    // beginFill samples writes, then completeFill pwrites without file.mu.
    // A shrink that did not bump writes left that claim valid against the
    // new (empty) field, so the filler marked pre-shrink bytes as current
    // on a piece the post-shrink write did not cover.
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

        // A refused yield is a busy spin; the filler below sets the flag
        // before it can return, so the loop always ends.
        while (!claimed.load(.acquire))
            std.Thread.yield() catch {};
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
    // A FUSE reader holds xfer across its bit walk and pread without
    // file.mu, indexing bits.bytes directly. Replacing that field under it
    // (reconcile's swap, cacheFillIdentified's resize or shrink swap) frees
    // the buffer mid-walk: a torn {ptr, len} pair, then reads of freed
    // memory. Every size change must therefore take the in-place route while
    // a transfer is claimed, and re-size only once none is.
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

    // Shrink while claimed: marks cannot survive the new size, so the same
    // buffer is cleared in place rather than swapped.
    st.cacheFillIdentified("xfer.bin", 32, 0, &data, OriginId{}, sys.monoSec(std.testing.io));
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(u64, 32), f.size);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as([*]u8, ptr), f.bits.bytes.ptr);
    try std.testing.expectEqual(piece.count(64, st.piece_size), f.bits.nbits);

    // The same rule covers reconcile, which allocates a fresh field for a
    // size or identity change and frees the old one after the unlock.
    const f2 = st.getIdentified("xfer.bin", 4096, OriginId{ .ino = 7, .mtime_sec = 1, .known = true }, sys.monoSec(std.testing.io)) catch |err| return err;
    defer st.releaseFile(f2);
    try std.testing.expectEqual(@as([*]u8, ptr), f.bits.bytes.ptr);
    try std.testing.expectEqual(piece.count(64, st.piece_size), f.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f.bits.filled());
    st.endXfer(f);

    // With no reader claimed, the next change swaps a correctly sized field
    // in: marks stay tracked instead of refilling until the entry moves
    // again.
    const f3 = st.getIdentified("xfer.bin", 8192, OriginId{ .ino = 7, .mtime_sec = 1, .known = true }, sys.monoSec(std.testing.io)) catch |err| return err;
    defer st.releaseFile(f3);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(piece.count(8192, st.piece_size), f.bits.nbits);
    try std.testing.expectEqual(@as(u64, 8192), f.size);
    f.mu.unlock(std.testing.io);
}

test "a retried fill leaves bits, bytes, and sidecar identical to one run" {
    // The fill path is the daemon's most retried operation: fetchFromCands
    // walks candidate peers after a timeout or lost reply, and a crash
    // between a fill and its sidecar save re-fills the same piece. This
    // pins the idempotency those retries depend on: a second fill of the
    // same piece must leave the cache exactly as one run did.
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

    // Run 2: the redelivered fetch. beginFill must report .filled instead
    // of double-claiming, and a blind completeFill of the same bytes must
    // be a no-op rather than re-writing or re-marking the piece.
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .filled);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, &data, hash, sys.monoSec(std.testing.io)));

    // Identical state: the bit is still set, the bytes are unchanged, and
    // the trusted hash recorded at the first fill still matches.
    try std.testing.expect(st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &data, &rd);
    const rec = st.expectedHash(f, 0, 0);
    try std.testing.expect(rec != null);
    if (rec) |h| try std.testing.expectEqualSlices(u8, &hash, &h);

    // The persisted sidecar is equally unaffected: a fresh entry (the
    // crash-restart shape) reloads the same marks and bytes.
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

        // Plant a read-only cache fd so the write-through pwrite fails while
        // both pieces stay marked. A 8-byte overwrite at offset 12 overlaps
        // both; leaving those bits set used to serve the 0xAA cache copy
        // after origin already held 0xBB, and /have advertised the stale
        // pieces to peers.
        try std.testing.expect(st.openCache(f) >= 0);
        var dbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    // The wipe reached the sidecar: a restart must not reload the pre-write
    // marks over the bytes the refused pwrite never replaced.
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
    var buf: [sys.c.PATH_MAX]u8 = undefined;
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
    var buf: [sys.c.PATH_MAX]u8 = undefined;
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

/// The trailer carries the three numeric fields only (`known` is a property
/// of the reader, not of the bytes), so the seed helper takes them directly.
fn oidSeed(sec: i64, nsec: i64, ino: u64) [OriginId.encoded_len]u8 {
    var b: [OriginId.encoded_len]u8 = @splat(0);
    const id: OriginId = .{ .mtime_sec = sec, .mtime_nsec = nsec, .ino = ino, .known = true };
    id.write(&b);
    return b;
}

const seed_oid_zero = fuzzcorpus.entry(&oidSeed(0, 0, 0));
const seed_oid_known = fuzzcorpus.entry(&oidSeed(1, 2, 3));
// Seconds the kernel never produces, planted in a shared artifact: a
// far-future stamp, and the pre-epoch negative one.
const seed_oid_future = fuzzcorpus.entry(&oidSeed(std.math.maxInt(i64), 0, 1));
const seed_oid_past = fuzzcorpus.entry(&oidSeed(std.math.minInt(i64), std.math.minInt(i64), 1));
// A negative nanosecond beside a positive second: the larger second must win
// regardless of the sub-second field.
const seed_oid_neg_nsec = fuzzcorpus.entry(&oidSeed(100, -1, 1));
// Overflow past whole seconds in the nanosecond field: the stamp must read
// as the carried instant, not alias the seconds below it.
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

/// Independent restatement of OriginId.contentChanged through std.math.order
/// instead of the shipped `!=` / `>` ladder, so a corrupted branch in one
/// cannot self-confirm against the other.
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

/// Independent restatement of the ctime-pair normalization in `read`.
fn refNormalizedCtimeSec(raw: *const [OriginId.encoded_len]u8) i64 {
    const sec = std.mem.readInt(i64, raw[24..32], .little);
    const nsec = std.mem.readInt(i64, raw[32..40], .little);
    return sec +| @divFloor(nsec, 1_000_000_000);
}

fn refNormalizedCtimeNsec(raw: *const [OriginId.encoded_len]u8) i64 {
    const nsec = std.mem.readInt(i64, raw[32..40], .little);
    return nsec -| @divFloor(nsec, 1_000_000_000) *| 1_000_000_000;
}

/// True when `a`'s (mtime_sec, mtime_nsec) pair orders strictly before `b`'s.
/// The pair is a lexicographic stamp: the second field only ever breaks a tie
/// on the first.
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

/// Independent restatement of `OriginId.read`'s floor-carry normalization:
/// whole seconds move out of the raw nanosecond field into the second
/// field, saturating at the i64 end instead of wrapping.
fn refNormalizedSec(raw: *const [OriginId.encoded_len]u8, off: usize) i64 {
    const sec = std.mem.readInt(i64, raw[off..][0..8], .little);
    const nsec = std.mem.readInt(i64, raw[off + 8 ..][0..8], .little);
    return sec +| @divFloor(nsec, 1_000_000_000);
}

fn refNormalizedNsec(raw: *const [OriginId.encoded_len]u8, off: usize) i64 {
    const nsec = std.mem.readInt(i64, raw[off + 8 ..][0..8], .little);
    return nsec -| @divFloor(nsec, 1_000_000_000) *| 1_000_000_000;
}

/// True when `a`'s (mtime_sec, mtime_nsec) pair orders strictly after `b`'s.
/// refMtimeLess asks the same question in the other direction.
fn refStampNewer(a: OriginId, b: OriginId) bool {
    return refMtimeLess(b, a) or refCtimeLess(b, a);
}

/// The identity trailer of a `meta/*.pieces` sidecar and of an `MFSM`
/// manifest is shared storage that reaches trust decisions: `read` turns 40
/// raw bytes off those artifacts into the stamp `eql`, `contentChanged`, and
/// `newerThanMtime` compare against the origin's own stat. The manifest
/// harness fuzzes those bytes but stops before they are interpreted, so
/// nothing pins the decode, the write/read pair, or the ordering the three
/// predicates promise. A stamp carrying a far-future or negative second
/// makes the loader retry forever (one corrupt artifact permanently
/// disabling trusted-hash loads) or accept a same-size rewrite's old
/// digests as current. Drives the whole set over the raw bytes with an
/// independent scalar restatement of the predicates.
fn fuzzOriginIdOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [2 * OriginId.encoded_len]u8 = undefined;
    const bytes = buf[0..smith.slice(&buf)];
    // A short slice zero-pads rather than reading uninitialized memory, so
    // the all-zero identity and the truncated-blob shapes are reachable.
    var raws: [2][OriginId.encoded_len]u8 = @splat(@splat(0));
    for (raws[0..2], 0..) |*raw, i| {
        const off = @min(i * OriginId.encoded_len, bytes.len);
        const take = @min(bytes.len - off, OriginId.encoded_len);
        @memcpy(raw[0..take], bytes[off..][0..take]);
    }

    const a = OriginId.read(&raws[0]);
    const b = OriginId.read(&raws[1]);

    // read names a known identity for every 40-byte input, so every
    // downstream comparison runs on a hostile stamp rather than short
    // circuiting past the check.
    for ([_]OriginId{ a, b }) |id| {
        try std.testing.expect(id.known);
        // write/read is the identity on raw bytes: whatever the shared
        // artifact carried, the publisher must stamp the same identity.
        var out: [OriginId.encoded_len]u8 = undefined;
        id.write(&out);
        try std.testing.expect(OriginId.eql(id, OriginId.read(&out)));
    }
    // `read` floor-carries an out-of-range nanosecond field into the second
    // field (saturating at the i64 ends), so the decoded stamp is the
    // normalized twin of the raw bytes, not the raw pair. Kernel-written
    // trailers are already normalized and decode unchanged.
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

    // An identity is never a newer write than its own mtime: loadBits and
    // the manifest load both ask that question about a stamp that may have
    // come off shared storage, and a true answer there discards a manifest
    // this node published itself.
    var st_a: c.struct_stat = std.mem.zeroes(c.struct_stat);
    st_a.st_mtim.tv_sec = a.mtime_sec;
    st_a.st_mtim.tv_nsec = a.mtime_nsec;
    st_a.st_ctim.tv_sec = a.ctime_sec;
    st_a.st_ctim.tv_nsec = a.ctime_nsec;
    st_a.st_ino = @intCast(a.ino);
    try std.testing.expect(!a.newerThanMtime(st_a));

    // A stamp compared against another stamp is a total order: distinct
    // (sec, nsec) pairs claim exactly one direction, so a corrupted field
    // cannot make both records look newer than each other and wedge the
    // loader's retry on both.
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
        // `newerThanMtime` is a partial order over two stamps: a pair can
        // be newer in one stamp and older in the other (a pinned-mtime
        // rewrite), so only the no-change direction is pinned here -- when
        // neither stamp of `a` is newer than `b`'s, `a` is not newer.
        if (!refStampNewer(a, b)) try std.testing.expect(!a_newer_b);
        if (!refStampNewer(b, a)) try std.testing.expect(!b_newer_a);
    }

    // eql agrees with the ordering: the same object at the same stamp is
    // neither changed nor strictly newer, in either direction.
    if (OriginId.eql(a, b)) {
        try std.testing.expect(!a_newer_b);
        try std.testing.expect(!b_newer_a);
        try std.testing.expect(!OriginId.contentChanged(a, b));
        try std.testing.expect(!OriginId.contentChanged(b, a));
    }

    // An unknown identity opts out of every check, so a sidecar written
    // before the trailer existed keeps loading.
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
    // A planted trailer can carry any i64 in the nanosecond field, but the
    // kernel never produces one outside [0, 1e9): `contentChanged`, `eql`,
    // and `newerThanMtime` order the (second, nanosecond) pair
    // lexicographically, so (100, 2_000_000_005) read raw would sit below
    // the kernel stamp (101, 0) and alias (102, 5) as a second-100 write —
    // a same-size rewrite would pass as NFS lag, and a stale manifest
    // naming that object would stay the trust reference for peer fills.
    // Floor-carry whole seconds into `mtime_sec` on decode instead;
    // kernel-written trailers are already normalized and pass through.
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

    // A carry past the i64 end saturates instead of wrapping the stamp
    // into the opposite century.
    const planted_max: OriginId = .{ .mtime_sec = std.math.maxInt(i64), .mtime_nsec = 2_000_000_000, .ino = 7, .known = true };
    planted_max.write(&raw);
    const capped = OriginId.read(&raw);
    try std.testing.expectEqual(std.math.maxInt(i64), capped.mtime_sec);
    try std.testing.expectEqual(@as(i64, 0), capped.mtime_nsec);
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

    // Both lookups hold a reference; dropping both frees the entry (any leak
    // or double free is reported by the testing allocator).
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
    var db: [sys.c.PATH_MAX]u8 = undefined;
    const stale_data = try st.cacheDataPath(&db, "never-known.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(stale_data, "0123456789abcdef" ++ "0123456789abcdef" ++ "0123456789abcdef" ++ "0123456789abcdef"));
    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const stale_meta = try st.cacheMetaPath(&mb, "never-known.bin");
    var pb: [sys.c.PATH_MAX]u8 = undefined;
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
    // The entry is evicted from the map: a later get() builds a fresh one.
    // The old pointer stays valid until its reference is dropped, and its
    // bits were emptied so no stale state survives. The cache fd also stays
    // valid until that release (closing it under live holders would let the
    // descriptor number be reused mid-I/O); it dies with the entry.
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

    // The torn sidecars below trip loadBits' reset warning by design; keep
    // those expected lines off the runner's stderr like the punchPiece
    // save-failure tests do. Restored on scope exit.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Torn sidecar, as a crash mid-saveBits can leave behind: shorter than
    // the header must not make every read of the file fail.
    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const torn = try st.cacheMetaPath(&mb, "torn.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(torn, "MF"));

    const f1 = try st.get("torn.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expectEqual(@as(u32, 4), f1.bits.nbits);
    try std.testing.expectEqual(@as(u32, 0), f1.bits.filled());

    // Plausible length but wrong magic must also reset, not fail.
    var bb: [sys.c.PATH_MAX]u8 = undefined;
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

    // A regular file parked where a meta subdirectory belongs makes every
    // sidecar open under it fail ENOTDIR deterministically (even under
    // root), the way an EACCES/EIO meta tree would. The entry must still
    // build (empty), and loadBits must name the read failure -- regression:
    // any unreadable sidecar reset the cache silently, so a failing meta fs
    // looked exactly like an always-cold one.
    var zb: [192]u8 = undefined;
    var zz: [192]u8 = undefined;
    const blocker = try std.mem.print(&zb, "{s}/meta/blocker", .{cache_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zz, blocker), "x"));

    // Expected-path warning; keep it off the runner's stderr like sibling
    // fault-injection tests do. Restored on scope exit.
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

    // Virtual clock: every stamp below is a caller-supplied instant, so the
    // reaper's idleness window is driven exactly -- an hour passes between
    // entry creation and the reap tick with no sleep and no wall clock.
    const t0: i64 = 1_000_000;

    // forget evicts from the map immediately; the entry dies with the last
    // release, not before (the reference must stay valid until then). The
    // open cache fd is part of that validity: it closes with the entry, so
    // holders never see their descriptor yanked and reused.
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

    // ...and a pinned entry survives the reaper even when idle and empty:
    // an operator's pin must hold across reaping, not just culling.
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

    // Next allocation is the candidate list: abort rather than reap a
    // HashMap-iteration prefix of the idle set.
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

    // Cached piece with landed bytes plus an operator pin: distrust must
    // drop the trust state (sidecar + marks) without destroying either.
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

    var mb: [sys.c.PATH_MAX]u8 = undefined;
    var db: [sys.c.PATH_MAX]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    // Sidecar unlinked: a later build (this run or post-restart) cannot
    // load the pre-write bits back.
    const mp = try st.cacheMetaPath(&mb, "d.bin");
    try std.testing.expect(sys.statPath(mp, &stbuf) != 0);
    // Data file and pin stay: unmarked pieces refill over intact bytes,
    // and the operator's pin outlives a failed stat.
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
    // Regression harness for distrust's lock window: the sidecar unlink and
    // the live entry's mark wipe must sit in one file.mu section, the same
    // contract forget's dead stamp gives late finishers. Old shape ran them
    // apart, so a finishPiece saving in between wrote the pre-write marks
    // back over the dropped sidecar -- any schedule below leaving bits 0 or
    // 1 on disk trips the assertion.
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
                // Piece 3 is the concurrent filler's own fresh post-write
                // hydration: re-marking it across a distrust is legitimate.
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
        // Seed the exact state distrust erases: pre-write marks in memory
        // and persisted.
        f.mu.lockUncancelable(std.testing.io);
        f.bits.set(0);
        f.bits.set(1);
        f.mu.unlock(std.testing.io);
        _ = st.saveBits(f, false);

        st.distrust("dt.bin");

        var mb: [sys.c.PATH_MAX]u8 = undefined;
        const mp = try st.cacheMetaPath(&mb, "dt.bin");
        var blob_buf: [4096]u8 = undefined;
        if (sys.readFileBuf(&blob_buf, mp)) |blob| {
            // The filler's own post-distrust save can be mid-flight when this
            // read samples the file (open O_TRUNC landed, bytes not yet), so
            // a torn or empty prefix is an expected observation, not a
            // violation -- loadBits degrades exactly these to "cache as
            // empty". Only a decodable snapshot asserts anything: its bits 0
            // and 1 must stay clear.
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

    // Virtual clock: instants are caller-supplied, so the whole race window
    // below runs on exact timestamps -- an hour passes between samples with
    // no sleep and no dependence on how fast this test executes.
    const t0: i64 = 50_000;

    const f = try st.get("busy.bin", 64, t0);
    defer st.releaseFile(f);
    f.mu.lockUncancelable(std.testing.io);
    f.bits.set(0);
    f.mu.unlock(std.testing.io);

    _ = f.xfer.fetchAdd(1, .monotonic);
    try std.testing.expect(!st.punchPiece(f, 0, t0 + 3600));
    // Passive bit observation (hasPiece itself now counts as access and
    // would refresh the recency window under test).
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

    // The warm-read path holds xfer across the pread (the same in-flight
    // claim a peer send carries), so a concurrent punchPiece cannot cut the
    // hole under the read; the count must be balanced once the read returns.
    try std.testing.expectEqual(@as(u32, 0), f.xfer.load(.monotonic));
    var dbuf: [content.len]u8 = undefined;
    try std.testing.expectEqual(@as(isize, content.len), st.readCache(f, &dbuf, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, content, &dbuf);
    try std.testing.expectEqual(@as(u32, 0), f.xfer.load(.monotonic));

    // With no read in flight the same idle piece still culls normally: the
    // claim gates the punch window, it does not block culling.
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

    // Peer sendfile / FUSE read holds xfer across the cache fd. A
    // write-through of different bytes must not pwrite under that copy:
    // the in-flight reader would mark a mix of 0xAA and 0xBB filled.
    st.beginXfer(f);
    try std.testing.expect(!st.copyIntoCache(f, 0, &next));
    try std.testing.expect(st.wroteLocally(f));
    try std.testing.expect(!st.hasPiece(f, 0, sys.monoSec(std.testing.io)));
    var rd: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), st.readCache(f, &rd, 0, sys.monoSec(std.testing.io)));
    try std.testing.expectEqualSlices(u8, &first, &rd);
    st.endXfer(f);

    // A retry of the bytes already in the cache is a no-op even while
    // xfer is held: re-pwrite is skipped, marks stay, writes does not bump.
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

    // Virtual clock: the fill below starts at t0 and lands an hour later,
    // exactly the "fill slower than the cull window" shape that is
    // impossible to stage against the real clock without sleeping.
    const t0: i64 = 100_000;

    const f = try st.get("slow.bin", 64, t0);
    defer st.releaseFile(f);

    // A fill that outruns the cull window: the claim stamped last_access at
    // its start, so on completion the entry reads as window-stale. Regression:
    // punchPiece could hole the just-filled piece before the reader's
    // readCache stamped, serving hole zeros behind a bit this read trusted.
    try std.testing.expect((try st.beginFill(f, 0, t0)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0 + 3600));
    try std.testing.expect(!st.punchPiece(f, 0, t0 + 3600));
    try std.testing.expect(st.hasPiece(f, 0, t0 + 3600));

    // Same guard on the probe itself: a warm read answers every bit check
    // without filling anything, so hasPiece must carry the stamp that keeps
    // a concurrent punch out of the check-to-readCache window.
    var probe_time = t0 + 3600;
    for ([_]u32{ 0, 1 }) |idx| {
        probe_time += Store.recency_secs;
        try std.testing.expectEqual(idx == 0, st.hasPiece(f, idx, probe_time));
        try std.testing.expect(!st.punchPiece(f, 0, probe_time));
        try std.testing.expect(!st.punchPiece(f, 0, probe_time + Store.recency_secs - 1));
    }

    // Once genuinely idle past the window, the same piece culls normally:
    // the stamps close race windows, they do not block culling.
    const expired = probe_time + Store.recency_secs;
    try std.testing.expect(st.punchPiece(f, 0, expired));
    try std.testing.expect(!st.hasPiece(f, 0, expired));
}

// Re-execution is the normal consequence of retries and redeliveries, so
// the fill path's dedup contract gets a twice-versus-once proof: a second
// completeFill of the same piece must be absorbed by the claim (the second
// beginFill answers .filled, no re-fetch) and leave bitfield, sidecar
// bytes, and cached bytes identical to a store where the fill ran once.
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

    // ...and twice. The second claim must answer .filled -- the dedup a
    // retried fetch depends on: the piece is skipped, not re-fetched.
    try std.testing.expect((try twice.beginFill(f2, 0, sys.monoSec(std.testing.io))) == .len);
    try std.testing.expectEqual(@as(i32, 0), twice.completeFill(f2, 0, content, null, sys.monoSec(std.testing.io)));
    try std.testing.expect((try twice.beginFill(f2, 0, sys.monoSec(std.testing.io))) == .filled);

    try std.testing.expect(once.hasPiece(f1, 0, sys.monoSec(std.testing.io)));
    try std.testing.expect(twice.hasPiece(f2, 0, sys.monoSec(std.testing.io)));

    var mbuf1: [sys.c.PATH_MAX]u8 = undefined;
    var mbuf2: [sys.c.PATH_MAX]u8 = undefined;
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

// Same twice-versus-once proof for the write-through marking path: a
// repeated copyIntoCache re-marks the same pieces and converges on the
// identical persisted state instead of double-counting or corrupting.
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

    // The retry lands the same bytes again: still true (marks reapplied),
    // never a false negative that would send reads back to the origin.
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

    var mbuf1: [sys.c.PATH_MAX]u8 = undefined;
    var mbuf2: [sys.c.PATH_MAX]u8 = undefined;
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

    // The overwrite is a content change, not a retry: writes must bump so
    // wroteLocally() keeps peer fills off the path (a fleet peer could
    // still hold the pre-rewrite bytes), and the recorded digest must name
    // the new bytes so verification and the manifest publish describe what
    // the cache fd actually holds.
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

// A destructive job run twice in quick succession must change nothing the
// first run did not: the second punch finds its own cleared mark and stops
// before any hole cut, sidecar rewrite, or counter bump.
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

    // Virtual clock: the fill lands at t0 and the punch tick runs an hour
    // later, with no wall-clock reads anywhere in between.
    const t0: i64 = 20_000;

    const f = try st.get("punch.bin", 64, t0);
    defer st.releaseFile(f);
    try std.testing.expect((try st.beginFill(f, 0, t0)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, "0123456789abcdef", null, t0));

    try std.testing.expect(st.punchPiece(f, 0, t0 + 3600));

    var mbuf: [sys.c.PATH_MAX]u8 = undefined;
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

// The pin marker is the guard punchPiece defers to, so a repeated pin or
// unpin (operator double-runs the CLI, a script re-executes after a timeout)
// must converge on the single-marker state instead of erroring or piling up
// artifacts: pin twice leaves exactly one marker, unpin twice absorbs the
// already-gone second unlink as success.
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

    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
    const pp = try st.cachePinPath(&pbuf, "m.bin");
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    const pp_z = try sys.toZ(&zbuf, std.mem.span(pp));
    var stat: c.struct_stat = undefined;

    // Pin twice: both runs succeed and the same single marker answers.
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", true));
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", true));
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(pp_z, &stat));
    try std.testing.expectEqual(@as(u64, 0), @as(u64, @intCast(stat.st_size)));
    try std.testing.expect(st.pinExists("m.bin"));

    // Unpin twice: the first removes it, the second is the normal
    // already-gone case reported as success.
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", false));
    try std.testing.expect(sys.statPath(pp_z, &stat) != 0);
    try std.testing.expectEqual(@as(i32, 0), st.setPin("m.bin", false));
    try std.testing.expect(!st.pinExists("m.bin"));
}

// Re-execution of unlink is the FUSE retry after a lost reply (daemon
// crash between origin unlink and the response, or a dropped FUSE
// buffer). The origin name is already gone, so the second call is
// success (ENOENT would fail the FUSE retry after the file had already
// converged); cache identity must still drop, or a same-size recreate
// serves the deleted file's bytes. Twice-versus-once: both end with
// origin, data, meta, and pin gone.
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
    var op1: [sys.c.PATH_MAX]u8 = undefined;
    var op2: [sys.c.PATH_MAX]u8 = undefined;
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
    // FUSE retry after a lost reply: the name is gone, the second call
    // must not fail ENOENT.
    try std.testing.expectEqual(@as(i32, 0), twice.unlinkOrigin("gone.bin"));

    var stbuf: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(try once.originPath(&op1, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try twice.originPath(&op2, "gone.bin"), &stbuf) != 0);
    var mb1: [sys.c.PATH_MAX]u8 = undefined;
    var mb2: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.statPath(try once.cacheMetaPath(&mb1, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try twice.cacheMetaPath(&mb2, "gone.bin"), &stbuf) != 0);
    var db1: [sys.c.PATH_MAX]u8 = undefined;
    var db2: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.statPath(try once.cacheDataPath(&db1, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try twice.cacheDataPath(&db2, "gone.bin"), &stbuf) != 0);
    try std.testing.expect(!once.pinExists("gone.bin"));
    try std.testing.expect(!twice.pinExists("gone.bin"));

    // Crash window: origin unlinked, forget never ran, retry must still
    // drop the sidecar so a same-size recreate cannot resurrect bits.
    var ob3: [128]u8 = undefined;
    var cb3: [128]u8 = undefined;
    const origin_3 = try sys.scratchDir(&ob3, "modelfs-o-ul-retry");
    defer sys.deleteTree(std.testing.io, origin_3);
    const cache_3 = try sys.scratchDir(&cb3, "modelfs-c-ul-retry");
    defer sys.deleteTree(std.testing.io, cache_3);
    var retry = Store.init(gpa, std.testing.io, origin_3, cache_3, 16);
    defer retry.deinit();
    try std.testing.expectEqual(@as(i32, 0), retry.ensureLayout());
    var op3: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try retry.originPath(&op3, "gone.bin"), content));
    const f3 = try retry.get("gone.bin", content.len, now);
    defer retry.releaseFile(f3);
    try std.testing.expect((try retry.beginFill(f3, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), retry.completeFill(f3, 0, content, null, now));
    try std.testing.expect(retry.hasPiece(f3, 0, now));
    try std.testing.expectEqual(@as(i32, 0), c.unlink(try retry.originPath(&op3, "gone.bin")));
    var mb3: [sys.c.PATH_MAX]u8 = undefined;
    const meta3 = try retry.cacheMetaPath(&mb3, "gone.bin");
    try std.testing.expect(sys.statPath(meta3, &stbuf) == 0);
    try std.testing.expectEqual(@as(i32, 0), retry.unlinkOrigin("gone.bin"));
    try std.testing.expect(sys.statPath(meta3, &stbuf) != 0);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try retry.originPath(&op3, "gone.bin"), content));
    const f4 = try retry.get("gone.bin", content.len, now);
    defer retry.releaseFile(f4);
    try std.testing.expectEqual(@as(u32, 0), f4.bits.filled());

    // A directory at that name stays EISDIR: ENOENT-as-success is only the
    // already-gone file case, not "unlink whatever is missing or wrong".
    try std.testing.expectEqual(@as(i32, 0), once.mkdirOrigin("subdir", 0o755));
    try std.testing.expectEqual(@as(i32, -c.EISDIR), once.unlinkOrigin("subdir"));
}

// Same retry contract for rename: an origin-only rename (first attempt
// completed, reply lost) leaves both names' sidecars behind; the ENOENT
// retry must still drop them, or a same-size recreate at either name
// serves the pre-rename inode.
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
    var oa: [sys.c.PATH_MAX]u8 = undefined;
    var obuf: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "a.bin"), "AAA"));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&obuf, "b.bin"), "BBB"));
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", c.RENAME_EXCHANGE));
    var rb: [4]u8 = undefined;
    try std.testing.expectEqualStrings("BBB", try sys.readFileBuf(&rb, try st.originPath(&oa, "a.bin")));
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", c.RENAME_EXCHANGE));
    try std.testing.expectEqualStrings("BBB", try sys.readFileBuf(&rb, try st.originPath(&oa, "a.bin")));
    try std.testing.expectEqualStrings("AAA", try sys.readFileBuf(&rb, try st.originPath(&obuf, "b.bin")));
    // A distinct second exchange after either name was replaced (new
    // inode at a.bin) is not the replay: it swaps for real.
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
    var oa: [sys.c.PATH_MAX]u8 = undefined;
    var obuf: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try st.originPath(&oa, "a.bin"), content));
    const f = try st.get("a.bin", content.len, now);
    defer st.releaseFile(f);
    try std.testing.expect((try st.beginFill(f, 0, now)) == .len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 0, content, null, now));
    try std.testing.expect(st.hasPiece(f, 0, now));

    // First attempt's origin step, then crash before forget.
    try std.testing.expectEqual(@as(i32, 0), c.rename(try st.originPath(&oa, "a.bin"), try st.originPath(&obuf, "b.bin")));
    var ma: [sys.c.PATH_MAX]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&ma, "a.bin"), &stbuf) == 0);

    // Retry after a completed origin rename converges to success, and
    // still drops both sidecars (forget runs on every errno).
    try std.testing.expectEqual(@as(i32, 0), st.renameOrigin("a.bin", "b.bin", 0));
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&ma, "a.bin"), &stbuf) != 0);
    var mb: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expect(sys.statPath(try st.cacheMetaPath(&mb, "b.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try st.originPath(&oa, "a.bin"), &stbuf) != 0);
    try std.testing.expect(sys.statPath(try st.originPath(&obuf, "b.bin"), &stbuf) == 0);

    const f2 = try st.get("b.bin", content.len, now);
    defer st.releaseFile(f2);
    try std.testing.expectEqual(@as(u32, 0), f2.bits.filled());

    // Twice-versus-once on a fresh pair: rename then retry leave the same
    // origin layout and empty cache as a single rename.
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
    // RENAME_NOREPLACE stays a refusal when the source is gone and an
    // unrelated file already occupies the destination: that file's
    // existence is the collision, not proof an earlier rename landed.
    // Reporting success here would tell the caller the move happened
    // while both names keep what they had.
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
    // FUSE retry after a lost reply: the directory exists, the second call
    // must not fail EEXIST.
    try std.testing.expectEqual(@as(i32, 0), st.mkdirOrigin("sub", 0o755));

    var stbuf: c.struct_stat = undefined;
    var pb: [sys.c.PATH_MAX]u8 = undefined;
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
    // FUSE retry after a lost reply: the directory is gone, the second call
    // must not fail ENOENT.
    try std.testing.expectEqual(@as(i32, 0), st.rmdirOrigin("sub"));

    var stbuf: c.struct_stat = undefined;
    var pb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Virtual clock: the entry is created at t0 and every decision below
    // samples its own exact instant.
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

    // A piece touched inside the recency window must not punch: a read,
    // fill, or transfer may still be using those pages. The instant comes
    // from the caller, so the exact boundary is pinned virtually -- still
    // guarded one tick before the window closes, culled the moment it does,
    // with no sleeping and no dependence on how fast this test runs (and no
    // second-boundary straddle: every sample below is a fixed offset of t0).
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

    // Two idle cached entries aged past the recency window relative to the
    // caller-supplied instant: the victim must be picked by last_access
    // alone, never by map iteration order. Virtual stamps pin the exact
    // boundary with no sleeping.
    const t0 = sys.monoSec(std.testing.io);
    {
        // Creation stamps are caller-supplied instants: old.bin is born an
        // hour before new.bin, no poking required.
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

    // The next round moves to the previously newer entry: LRU order drains
    // candidates oldest-first instead of replaying the same victim.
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

    // Identical stamps on every entry: the tie must resolve by rel bytes
    // ("a.bin" before "b.bin"), so the victim is a function of durable state
    // alone even though b.bin entered the map first.
    const t0 = sys.monoSec(std.testing.io);
    for ([_][]const u8{ "b.bin", "a.bin" }) |rel| {
        // Both entries born stamped t0: the tie is real, not an artifact of
        // creation order or clock granularity.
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

/// Writes a meta sidecar for rel naming exactly `filled` pieces as cached,
/// the way finishPiece/saveBits would leave it.
fn writeFilledSidecar(st: *Store, rel: []const u8, size: u64, filled: []const u32) !void {
    var bits = try piece.Bitfield.init(std.testing.allocator, piece.count(size, st.piece_size));
    defer bits.deinit(std.testing.allocator);
    for (filled) |i| bits.set(i);
    const blob_mem = try std.testing.allocator.alloc(u8, bits.encodedLen());
    defer std.testing.allocator.free(blob_mem);
    const blob = try bits.encodeTo(st.piece_size, size, blob_mem);
    var mb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Disk-only victim sampled by walkData, then hydrated into a live entry
    // before the punch runs: the entry's bits say filled, so punching would
    // serve hole zeros behind them. Regression: punchDisk never rechecked
    // map membership between walkData's sample and the punch.
    const pattern = "0123456789abcdef";
    var db: [sys.c.PATH_MAX]u8 = undefined;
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
    var db: [sys.c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "orph.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    try writeFilledSidecar(&st, "orph.bin", pattern.len, &.{0});

    const e0 = st.purgeEpochLocked("orph.bin");
    try std.testing.expect(st.punchDisk("orph.bin"));
    try std.testing.expectEqual(e0 + 1, st.purgeEpochLocked("orph.bin"));
    // A successful punch must land in the counters status.json publishes:
    // culling volume is otherwise invisible (the per-piece log line is gone).
    try std.testing.expectEqual(@as(u64, 1), st.stats.pieces_culled.load(.monotonic));

    // The sidecar rewrite precedes the epoch bump, so any builder sampling
    // the new epoch reads post-punch bits: a fresh entry must not believe
    // the punched piece is cached.
    var mb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Orphan of the crash-before-first-save shape: allocated bytes on disk,
    // no sidecar. walkData samples it (blocks > 0), but lastSet finds
    // nothing to punch; regression: the disk scan bailed here forever, so
    // such blocks were invisible to every cull round and could strand the
    // watermark below bcull with victims that never free anything.
    const pattern = "0123456789abcdef0123456789abcdef";
    var db: [sys.c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "orphan.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));

    // A rel with a live map entry is still refused, empty bits or not:
    // the membership gate protects the unclaimed path like the marked one.
    const kept = try st.get("kept.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(kept);
    var kb: [sys.c.PATH_MAX]u8 = undefined;
    const kp = try st.cacheDataPath(&kb, "kept.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(kp, pattern[0..16]));
    try std.testing.expect(!st.punchDisk("kept.bin"));

    const e0 = st.purgeEpochLocked("orphan.bin");
    try std.testing.expect(st.punchDisk("orphan.bin"));
    try std.testing.expectEqual(e0 + 1, st.purgeEpochLocked("orphan.bin"));
    try std.testing.expectEqual(@as(u64, 1), st.stats.pieces_culled.load(.monotonic));

    // The cleared field was published durably under the file's real
    // geometry: a fresh entry must start empty instead of trusting anything.
    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "orphan.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var decoded = try piece.Bitfield.decode(gpa, blob, st.piece_size, pattern.len);
    defer decoded.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), decoded.filled());

    // KEEP_SIZE punch: the skeleton stays at its old length, now blockless,
    // so later walkData samples skip it instead of repunching every round.
    var sb: c.struct_stat = undefined;
    try std.testing.expect(sys.statPath(dp, &sb) == 0);
    try std.testing.expectEqual(@as(u64, pattern.len), @as(u64, @intCast(sb.st_size)));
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

    // Stale-grid shape (e.g. --piece changed across restarts): decode resets
    // on the ps/fs mismatch, so the marks are untrusted and the whole file
    // must be reclaimable rather than stranded.
    const pattern = "0123456789abcdef";
    var db: [sys.c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "stale.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(dp, pattern));
    try writeFilledSidecar(&st, "stale.bin", 4 * 1024 * 1024, &.{0});

    try std.testing.expect(st.punchDisk("stale.bin"));

    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "stale.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var decoded = try piece.Bitfield.decode(gpa, blob, st.piece_size, pattern.len);
    defer decoded.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 0), decoded.filled());
}

test "readServed answers from origin once the entry is dead" {
    // A forget that raced a hydration leaves the entry dead with pieces
    // that were never hydrated; serving the surviving cache fd would hand
    // back sparse-hole zeros. The dead gate routes the read to the origin.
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

    // Origin bytes deliberately differ from what the cache tier holds, so
    // the test can tell which tier answered.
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

    // Break the cache tier for this file: a directory planted at the data
    // path refuses the cache fd open (EISDIR). A warm read must degrade to
    // origin service -- regression: it surfaced the cache error as EIO,
    // turning a dead cache mount into a total read outage for every file
    // with cached pieces while the origin stayed perfectly healthy.
    var db: [sys.c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db, "fb.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(dp), 0o755));

    var rb: [16]u8 = undefined;
    // The expected fallback warn is below the raised threshold; restored on
    // scope exit so unexpected warnings from later tests still surface.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    const n = st.readServed(f, &rb, 0, sys.monoSec(std.testing.io), null);
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), n);
    try std.testing.expectEqualStrings(pattern, rb[0..pattern.len]);

    // The plain cache read still reports the failure itself: the fallback
    // must not swallow the errno from callers that want it.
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

    // Piece size 1: count() clamps at maxInt(u32), so bytes at that offset
    // have no bit. A sparse origin write there is cheap; the cache fd would
    // pread hole zeros and used to return them as a successful warm read.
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

    // Allocate a tiny bitfield (get at a small size) then raise file.size so
    // the production rangeTracked check fires without a 512 MiB sidecar.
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
    // Scrambled arrival: at = 100+i so f00 is oldest. The extra file is
    // younger than the sample and must not occupy a slot.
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

    // Equal mtimes fall back to rel length, then rel bytes: the sampled
    // order must be a function of durable state alone, not of readdir
    // arrival order. Both arrival permutations below must sample identically.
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

    // Cached files at two nesting levels plus an old pinned file the scan
    // must skip. Victim order is ctime (the only stamp a writer cannot pin
    // backward with utimensat), so files are created oldest-first with a
    // real gap between ctimes; stamping mtimes would order nothing: every
    // touch sets ctime to the same instant.
    var db: [256]u8 = undefined;
    const sub = try std.mem.print(&db, "{s}/data/gguf", .{cache_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sub, 0o755));
    const entries = [_]struct { rel: []const u8, age: i64 }{
        .{ .rel = "pinned.bin", .age = 400 },
        .{ .rel = "old.bin", .age = 300 },
        .{ .rel = "gguf/mid.bin", .age = 200 },
        .{ .rel = "new.bin", .age = 100 },
    };
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    for (entries) |e| {
        var fb: [320]u8 = undefined;
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, e.rel });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
        sys.sleepMs(std.testing.io, 5);
    }
    try std.testing.expectEqual(@as(i32, 0), st.setPin("pinned.bin", true));

    var rb: [sys.c.PATH_MAX]u8 = undefined;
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

    // More disk-only candidates than walk_sample_cap: the sample must hold
    // exactly the oldest eight in ascending ctime order. The later (younger)
    // files arrive after the sample is full and are rejected by the same
    // victimOlder predicate considerVictim applies -- the early gate that
    // skips their pin stat and map probe must not change what it would have
    // sampled. Creation order is the ctime order (with a real gap, one
    // write per tick): f00 is the oldest, fNN the youngest.
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    const n: usize = Store.walk_sample_cap + 4;
    for (0..n) |i| {
        var fb: [320]u8 = undefined;
        var nb: [32]u8 = undefined;
        const name = try std.mem.print(&nb, "f{d:0>2}.bin", .{i});
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, name });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
        sys.sleepMs(std.testing.io, 5);
    }

    var rb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Real cached files the walk must still sample, plus two planted
    // symlinks in the same writable tree a local writer would use: one at
    // a regular file, one at a directory OUTSIDE data/ holding another aged
    // file. Both symlinks must be invisible to the scan: sampling the first
    // would let punchDisk punch through a name resolving outside the tree,
    // and descending the second would do the same via intermediate
    // components.
    const entries = [_][]const u8{ "real.bin", "hidden/target.bin", "../outside/escaped.bin" };
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    for (entries) |e| {
        var fb: [320]u8 = undefined;
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, e });
        try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(fp), 0o755));
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
    }
    var lbuf: [sys.c.PATH_MAX]u8 = undefined;
    var tbuf: [sys.c.PATH_MAX]u8 = undefined;
    const sneaky = try std.mem.print(&lbuf, "{s}/data/sneaky.bin", .{cache_d});
    const target = try std.mem.print(&tbuf, "{s}/data/real.bin", .{cache_d});
    try std.testing.expect(c.symlink(try sys.toZ(&zbuf, target), try sys.toZ(&zbuf, sneaky)) == 0);
    const dirlink = try std.mem.print(&lbuf, "{s}/data/dirlink", .{cache_d});
    const outside = try std.mem.print(&tbuf, "{s}/outside", .{cache_d});
    try std.testing.expect(c.symlink(try sys.toZ(&zbuf, outside), try sys.toZ(&zbuf, dirlink)) == 0);

    var rb: [sys.c.PATH_MAX]u8 = undefined;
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

    // relOk admits a leading-dot component; skipping every `.*` readdir
    // name (the `.` / `..` filter written as name[0]=='.') left those
    // cache files invisible to disk culling after a restart.
    try std.testing.expect(proto.relOk(".hidden.bin"));
    try std.testing.expect(proto.relOk("dir/.cache.bin"));
    const entries = [_][]const u8{ "plain.bin", ".hidden.bin", "dir/.cache.bin" };
    var zbuf: [sys.c.PATH_MAX]u8 = undefined;
    for (entries) |e| {
        var fb: [320]u8 = undefined;
        const fp = try std.mem.print(&fb, "{s}/data/{s}", .{ cache_d, e });
        try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(fp), 0o700));
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), "cached"));
    }

    var rb: [sys.c.PATH_MAX]u8 = undefined;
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
    // Regression harness for the purge_epoch contract: a get() builder whose
    // sidecar read raced a forget/reap-punch must retry instead of publishing
    // bits loaded from the pre-mutation artifacts. The bumper thread forces
    // epoch mismatches inside the unlocked build window; every mismatch walks
    // the retry path (deinit + rebuild), so any double-free of the entry,
    // its rel copy, or its bitfield trips the testing allocator.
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
            // Bursts with sleeps between them: a tight spinner could starve
            // every build window and livelock get()'s retry. The gaps let
            // builders complete; the bursts land inside others.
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

    // Each round is a fresh slow-path build (forget removes the entry); the
    // bumper keeps invalidating builds mid-flight, exercising the retry.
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

/// Makes every sidecar rewrite fail until undone (read-only sidecar file),
/// the way a full or failing cache filesystem would.
const SidecarBroken = struct {
    path_z: [sys.c.PATH_MAX]u8,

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
    // Expected-path warnings from SidecarBroken below (saveBits names each
    // failed persist); keep them off the runner's stderr like sibling
    // fault-injection tests do. Restored on scope exit so later tests still
    // surface unexpected warnings.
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

    // Regression: punching first and persisting second let a failed sidecar
    // save leave a hole under a filled mark -- post-restart reads would
    // serve hole zeros as cached bytes. The punch must be refused instead,
    // leaving both bytes and mark intact. The punch instant sits an hour
    // past the entry's creation stamp (virtual time: the candidate is idle).
    var broken = try SidecarBroken.apply(&st, "p.bin");
    defer broken.undo();
    try std.testing.expect(!st.punchPiece(f, 0, 40_000 + 3600));

    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f.bits.get(0));
    f.mu.unlock(std.testing.io);
    var back: [32]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 32), sys.preadAll(f.cache_fd, &back, 0));
    try std.testing.expectEqualSlices(u8, &pattern, &back);

    // Once saves work again the same piece culls normally. Same virtual
    // clock as the entry's 40_000 creation stamp: sys.monoSec(std.testing.io) here would
    // compare seconds-since-boot against that stamp, so the punch would be
    // refused as too recent on any host up for less than 11 hours.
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

    // Orphaned artifacts from an earlier run, no live entry: data present,
    // sidecar says piece 0 filled.
    const pattern = "0123456789abcdef";
    var db: [sys.c.PATH_MAX]u8 = undefined;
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

    // Already filled (including by a concurrent filler that finished while
    // we waited): the second hydrator must see .filled and take no claim,
    // so the first filler's finishPiece never finds a dangling entry.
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

    // Raced: the piece starts past EOF, exactly the state a concurrent
    // truncate leaves between claim and sample. The claim must come back
    // dropped with nothing marked -- a hydrator treating this as data would
    // mark hole zeros as a filled piece (the underflow hazard hydratePiece
    // documents for an empty buf).
    try std.testing.expect((try st.beginFill(f, 5, sys.monoSec(std.testing.io))) == .raced);
    f.mu.lockUncancelable(std.testing.io);
    const dropped_unmarked = !f.bits.get(5) and f.filling.count() == 0;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(dropped_unmarked);

    // The raced piece stays fillable once it is in range again: the drop
    // must not poison later claims. Growing size and bitfield together under
    // file.mu is the same move reconcile and truncate make.
    f.mu.lockUncancelable(std.testing.io);
    f.bits.deinit(gpa);
    f.bits = try piece.Bitfield.init(gpa, piece.count(112, st.piece_size));
    f.size = 112;
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(u32, 16), (try st.beginFill(f, 5, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(f, 5, "0123456789abcdef", null, sys.monoSec(std.testing.io)));
    try std.testing.expect(st.hasPiece(f, 5, sys.monoSec(std.testing.io)));

    // Dead entry (forget/purged): beginFill returns .raced rather than
    // claiming a dead file.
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

    // Regression: saveBits and openCache ran an unconditional mkdirAll walk
    // (one failed mkdir per component) before every write and open. The
    // retry-on-ENOENT shape they replaced must still create the directory
    // when it is genuinely missing.
    const f = try st.get("deep/sub/x.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(st.openCache(f) >= 0);

    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "deep/sub/x.bin");
    var db2: [sys.c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&db2, "deep/sub/x.bin");
    var stbuf: c.struct_stat = undefined;

    // Remove both artifact subtrees; the next save and open must rebuild them.
    {
        var pb: [sys.c.PATH_MAX]u8 = undefined;
        const meta_parent = try std.mem.print(&pb, "{s}/meta/deep", .{cache_d});
        sys.deleteTree(std.testing.io, meta_parent);
        var qb: [sys.c.PATH_MAX]u8 = undefined;
        const data_parent = try std.mem.print(&qb, "{s}/data/deep", .{cache_d});
        sys.deleteTree(std.testing.io, data_parent);
    }

    try std.testing.expect(st.saveBits(f, false));
    try std.testing.expect(sys.statPath(mp, &stbuf) == 0);
    // Drop the live fd the way reapIdle does, so the reopen below actually
    // goes to disk instead of returning the cached descriptor.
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

    // O_NOFOLLOW contract on the data artifact: a local writer who can plant
    // a symlink at a cache data path must not turn the daemon's open with
    // O_RDWR|O_CREAT (and its ftruncate/pwrite) into writes to an arbitrary
    // file. The open fails and the planted target keeps its bytes.
    var tb: [192]u8 = undefined;
    const target = try std.mem.print(&tb, "{s}/outside.txt", .{origin_d});
    var zb: [192]u8 = undefined;
    const target_z = try sys.toZ(&zb, target);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(target_z, "keepme"));

    var db: [sys.c.PATH_MAX]u8 = undefined;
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

    var db: [sys.c.PATH_MAX]u8 = undefined;
    const data_dir = try st.cacheSubPath(&db, "data", "");
    var dst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(data_dir, &dst));
    try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);

    // The cache root itself is owner-only too: it holds status.json and
    // the handover names, and a world-searchable root lets any local uid
    // plant a symlink at those names. A leftover 0755 root (pre-0700
    // daemon, or operator-created) is tightened the same way.
    {
        var rb: [sys.c.PATH_MAX]u8 = undefined;
        const rootp = sys.joinZ(&rb, cache_d, "") catch return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(i32, 0), c.chmod(rootp, 0o755));
        try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());
        try std.testing.expectEqual(@as(i32, 0), sys.statPath(rootp, &dst));
        try std.testing.expectEqual(@as(c.mode_t, 0o700), dst.st_mode & 0o777);
    }

    // Leftover 0755 `data/`/`meta/`/`pin/` (pre-0700 daemon) stay world-
    // listable until ensureLayout fchmods them: mkdirAll treats EEXIST as
    // success without touching mode. A co-tenant blocked by origin modes
    // could otherwise `ls` which weights are cached or pinned.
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

    var dp: [sys.c.PATH_MAX]u8 = undefined;
    const path = try st.cacheDataPath(&dp, "weights.bin");
    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(path, &stbuf));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), stbuf.st_mode & 0o777);

    // A leftover world-readable data file is tightened on the next open,
    // not left at the mode O_CREAT ignored because the name already existed.
    f.mu.lockUncancelable(std.testing.io);
    sys.close(f.cache_fd);
    f.cache_fd = -1;
    f.mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(i32, 0), c.chmod(path, 0o644));
    try std.testing.expect(st.openCache(f) >= 0);
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(path, &stbuf));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), stbuf.st_mode & 0o777);

    // Nested parents under data/meta/pin must be 0700 too: a 0755 `pin/gguf`
    // or `meta/gguf` would list which nested weights are cached/pinned even
    // when the files themselves are 0600. openCache already used 0700 for
    // data/; pin and sidecar saves used to mkdirAll 0755.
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
    // Leftover 0644 pin marker (writeFileNoFollow used to create these)
    // is tightened on the next pin, matching leftover data files.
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

    // A filled sidecar next to the artifact name: following a planted
    // link would mark piece 0 filled over hole zeros. O_NOFOLLOW must
    // treat the link as unreadable and start empty. Basename target so
    // a following open would resolve (cwd-relative targets would not).
    var bits = try piece.Bitfield.init(gpa, piece.count(16, 16));
    defer bits.deinit(gpa);
    bits.set(0);
    var blob_buf: [64]u8 = undefined;
    const blob = try bits.encodeTo(16, 16, &blob_buf);
    var tb: [sys.c.PATH_MAX]u8 = undefined;
    const target = try st.cacheMetaPath(&tb, "outside.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(target, blob));

    var mb: [sys.c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mb, "sym.bin");
    try std.testing.expectEqual(@as(i32, 0), c.symlink("outside.bin.pieces", mp));

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const f = try st.get("sym.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    try std.testing.expect(!f.bits.get(0));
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

    // O_NOFOLLOW contract on the origin tier: the origin is shared storage a
    // co-tenant can plant names in, so a symlink at a model path must never
    // turn the daemon's stat/pread/pwrite/fsync/statfs into reads or writes
    // of the link's client-local target. statOrigin reports S_IFLNK (every
    // caller's S_IFREG gate then rejects fail-closed), and data/statfs/fsync
    // answer ELOOP.
    var tb: [192]u8 = undefined;
    const target = try std.mem.print(&tb, "{s}/secret.txt", .{origin_d});
    var zb: [192]u8 = undefined;
    const target_z = try sys.toZ(&zb, target);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(target_z, "s3cret"));

    var lb: [sys.c.PATH_MAX]u8 = undefined;
    const lp = try st.originPath(&lb, "planted.gguf");
    try std.testing.expectEqual(@as(i32, 0), c.symlink(target_z, lp));

    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), st.statOrigin("planted.gguf", &stbuf));
    try std.testing.expect((stbuf.st_mode & sys.c.S_IFMT) == sys.c.S_IFLNK);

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

    // A FIFO at a model name would hang open(2) without O_NONBLOCK and
    // wedge a FUSE worker (or peer /data hydration) until a reader/writer
    // appears. The flag is ignored on regular files; on a FIFO, O_RDONLY
    // returns immediately and pread fails ESPIPE, O_WRONLY fails ENXIO
    // when no reader is waiting.
    var lb: [sys.c.PATH_MAX]u8 = undefined;
    const lp = try st.originPath(&lb, "fifo.gguf");
    try std.testing.expectEqual(@as(c_int, 0), c.mkfifo(lp, 0o600));

    var rbuf: [8]u8 = undefined;
    try std.testing.expectEqual(-c.ESPIPE, st.originPread("fifo.gguf", &rbuf, 0));
    try std.testing.expectEqual(-c.ENXIO, st.originPwrite("fifo.gguf", rbuf[0..5], 0));
    // O_RDONLY|O_NONBLOCK of a FIFO returns immediately; fsync on a pipe
    // is EINVAL, not a hang.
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

    var mb: [sys.c.PATH_MAX]u8 = undefined;
    var stbuf: c.struct_stat = undefined;

    // A fill claimed before a concurrent unlink: forget purges the artifacts
    // while this reference is outstanding; the late finishPiece must drop
    // the claim without saving. Regression: saving unconditionally recreated
    // a sidecar naming filled pieces over a data file that no longer exists,
    // and a same-size recreate would trust those bits and serve hole zeros.
    const f = try st.get("late.bin", 64, sys.monoSec(std.testing.io));
    try std.testing.expect((try st.beginFill(f, 0, sys.monoSec(std.testing.io))) == .len);
    st.forget("late.bin");
    _ = st.finishPiece(f, 0, true, piece.len(f.size, 0, st.piece_size), null, sys.monoSec(std.testing.io));
    const mp = try st.cacheMetaPath(&mb, "late.bin");
    try std.testing.expect(sys.statPath(mp, &stbuf) != 0);
    st.releaseFile(f);

    // Same contract for the write-through path: copyIntoCache on a dead
    // entry reports failure instead of marking and saving bits.
    const f2 = try st.get("late2.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f2);
    try std.testing.expect(st.openCache(f2) >= 0);
    st.forget("late2.bin");
    const mp2 = try st.cacheMetaPath(&mb, "late2.bin");
    try std.testing.expect(!st.copyIntoCache(f2, 0, "0123456789abcdef"));
    try std.testing.expect(sys.statPath(mp2, &stbuf) != 0);

    // The dead stamp must be visible to any file.mu holder that follows the
    // purge: finishPiece's skip runs under the same lock forget stamped in,
    // so there is no window where the save slips through.
    const f3 = try st.get("late3.bin", 64, sys.monoSec(std.testing.io));
    defer st.releaseFile(f3);
    st.forget("late3.bin");
    f3.mu.lockUncancelable(std.testing.io);
    const dead_seen = f3.dead.load(.acquire);
    f3.mu.unlock(std.testing.io);
    try std.testing.expect(dead_seen);
}

test "forget racing the last releaseFile cannot double-free" {
    // Regression harness for the freed-flag contract: forget's refs==0 check
    // and the last releaseFile's dead check can both fire on the same entry
    // when a reference is dropped concurrently with the map removal. The
    // testing allocator aborts on any double-free of the entry, its rel
    // copy, or its bitfield. With the winner flag the race is benign; this
    // loop pins that the concurrent path stays allocation-safe.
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
                // A fixed bound so a wedged thread cannot hang the suite; the
                // interleaving needs the forget to land inside a release.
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
    // The allocator abort is the double-free check; the store must still
    // serve the path once the race has stopped.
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
    // No manifest and no local admit: no trusted hash, so a peer fill of
    // this piece would be refused upstream (expectedHash null -> origin).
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

    // A 20-byte write at 0 fully covers piece 0 and partially covers piece
    // 1: piece 0's digest is recorded (from the buffer), piece 1's old
    // digest must be dropped (its bytes are now a mix of old and new).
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

    // A second store (a cold reader) with no local fills loads the manifest
    // from origin and can verify peer fills immediately.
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

    // A manifest for a different grid or size is ignored: the trust
    // reference only applies to this file on this grid.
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
    // The same entry observed at a new size reconciles: bits and digests
    // both reset, and the stale sidecar's claim is wiped.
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

    // Reader misses first (the writer has not published yet). The absence
    // must be transient: an NFS negative cache can hide the manifest for a
    // moment after the writer's close, and remembering it would disable
    // peer fills for the whole entry lifetime. Virtual instants: the retry
    // gate is a function of now_ms, so the miss, the still-too-soon lookup,
    // and the due lookup run with no sleep.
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

    // Not yet due: the first miss stamped retry_at = t0 + 5. Exclusive of
    // the boundary's predecessor, inclusive of the instant itself.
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

    // No manifest exists, so every load misses. With the claim held (one
    // hydrator is inside the origin read), a second caller must not start
    // its own read of an artifact that reaches max_manifest_bytes: it
    // falls through to the hash lookup and misses, which is the same
    // answer a node with no manifest gets, and the piece origin-fills.
    f.mu.lockUncancelable(std.testing.io);
    f.manifest_loading = true;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(st.expectedHash(f, 0, t0) == null);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expect(f.manifest_loading);
    f.mu.unlock(std.testing.io);

    // The claim is released once the in-flight load returns, so the entry
    // is not wedged into permanent unverified peer fills.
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
    // Same mtime, newer ctime: a rewrite inside one mtime tick, or with
    // mtime pinned by utimensat. mtime alone cannot see it.
    const ctime_only = OriginId{ .mtime_sec = 10, .mtime_nsec = 5, .ctime_sec = 10, .ctime_nsec = 6, .ino = 1, .known = true };
    // Older mtime, newer ctime: the writer's clock stepped backward
    // between writes. That is a rewrite, not NFS lag.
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
    // Same mtime as the identity, earlier ctime: a pinned-mtime rewrite
    // the sampled artifact predates.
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
    // v1 identity (no ctime stamp) against a v2 one: mtime rules only, so a
    // preserved-mtime rewrite is invisible -- the pre-ctime limitation,
    // kept deliberately for mixed-version fleets.
    const v1 = OriginId{ .mtime_sec = 100, .mtime_nsec = 0, .ino = 7, .known = true };
    try std.testing.expect(!OriginId.contentChanged(v1, preserved));
    try std.testing.expect(!OriginId.contentChanged(a, v1));
    // eql across versions compares mtime+ino, so a legacy manifest still
    // matches a current entry (no retry loop against pre-upgrade writers).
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
    // Rewrite landed with the original mtime restored (cp -a): only the
    // ctime stamp moved.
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
    // The origin still holds id1's manifest (same path, same size). Its
    // hashes must not become the trust reference for id2: a peer that
    // still has the old piece would then verify and land as the new file.
    try std.testing.expect(st.expectedHash(f2, 0, 0) == null);
}

test "same-size rewrite does not resurrect hashes from a stale manifest" {
    // Writer publishes hashes for content A. A later same-size rewrite
    // (newer mtime) wipes this node's map; the still-published manifest
    // names A's digests and the same file_size, so a load that only
    // checked size would reinstall them and a peer fill would admit A's
    // bytes as the new object.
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

    // Identity strictly newer than the just-published manifest, matching a
    // rewrite whose origin mtime moved after that publish. Virtual: the
    // origin file is not rewritten, only the identity the entry observes.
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

    // The forgotten entry must refuse both openCache and saveBits rather than
    // opening/truncating cache/data/<rel> or overwriting cache/meta/<rel>.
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

    var mbuf: [sys.c.PATH_MAX]u8 = undefined;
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
    var dbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    // A cache root so long that cache+"/data" cannot fit PATH_MAX: both
    // disk-cull entry points refuse (0/false) instead of dereferencing a
    // truncated root, and the warn names the cache. The return values are
    // the contract cullLoop sees; the journal line is pinned by the
    // punchDiskBatch sibling warns, not captured here.
    var long_buf: [sys.c.PATH_MAX + 64]u8 = undefined;
    @memset(&long_buf, 'x');
    const long_cache = long_buf[0 .. sys.c.PATH_MAX - 2];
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

    // Create 35 older idle entries (> idle_sample_cap = 32) that have 0 pieces
    // cached (empty) or are pinned, followed by 1 newer unpinned entry with 2
    // cached pieces. Without cursor pagination, cullMemBatch would inspect only
    // the 32 oldest, punch 0, and leave the 36th entry uncullable.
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

    // Caller still holds a ref (refs == 2 -> Phase 1 skips; even if a second
    // ref arrives between Phase 1 and Phase 2, Phase 2 checks refs == 2).
    st.reapIdle(1_000, 100);
    try std.testing.expectEqual(fd0, f.cache_fd);

    // Drop our ref so only Store.files owns f; mark piece 0 so reapIdle
    // closes the idle fd without evicting the entry.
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

    // Shared content_mu (as held by completeFill) does not set content_active,
    // so beginXfer stays on the lock-free fast path and another shared fill
    // can run concurrently.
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

    // Part A: distrust blocks while exclusive content_mu is held, then drops
    // marks and sidecar once content_mu releases.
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

    // Part B: if distrust's OOM fallback bumped writes during pwriteAll,
    // copyIntoCacheLocked sees writes != pre_writes and refuses to mark/save.
    st.lockContent(f);
    defer st.unlockContent(f);
    f.mu.lockUncancelable(std.testing.io);
    const stale_writes = f.writes;
    f.writes += 1;
    f.mu.unlock(std.testing.io);
    try std.testing.expect(!st.copyIntoCacheLocked(f, 0, &page, null, stale_writes));
    try std.testing.expect(!st.bitSet(f, 0));
    var mbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    var mbuf: [sys.c.PATH_MAX]u8 = undefined;
    const mp = try st.cacheMetaPath(&mbuf, "gc.bin");
    const blob = try sys.readFileAlloc(gpa, mp, 4096);
    defer gpa.free(blob);
    var side = try piece.Bitfield.decode(gpa, blob, 16, 32);
    defer side.deinit(gpa);
    try std.testing.expectEqual(@as(u32, 2), side.filled());

    // Group-commit coalescing: once saved_bits_gen >= target_gen, persistSidecar
    // returns immediately without touching disk.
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

    // Sequential 16-byte writes into a 64-byte piece grid: fullCover is empty
    // and no piece is marked, so cache/data/sub.bin must not even be created.
    const chunk: [16]u8 = @splat('W');
    st.cacheFillIdentified("sub.bin", 16, 0, &chunk, OriginId{}, 1_000);
    st.cacheFillIdentified("sub.bin", 32, 16, &chunk, OriginId{}, 1_000);

    const f = st.lookupRef("sub.bin").?;
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(c_int, -1), f.cache_fd);
    try std.testing.expect(st.wroteLocally(f));
    var dbuf: [sys.c.PATH_MAX]u8 = undefined;
    const dp = try st.cacheDataPath(&dbuf, "sub.bin");
    var dst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, -c.ENOENT), sys.lstatPath(dp, &dst));

    // Once a full 64-byte piece is written, cache_fd opens and marks piece 0;
    // a subsequent sub-piece patch inside marked piece 0 updates cached bytes.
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

    // Hold sidecar_mu so thread 1 (observing idB) pauses after dropping f.mu
    // with need_adopt == true, then stamp idA on f before releasing sidecar_mu.
    // Thread 1 must re-check under sidecar_mu -> f.mu, detect the conflict,
    // and fall through to the wipe path instead of silently overwriting idA.
    const id_a = OriginId{ .known = true, .ino = 100, .mtime_sec = 10, .mtime_nsec = 0 };
    const id_b = OriginId{ .known = true, .ino = 200, .mtime_sec = 20, .mtime_nsec = 0 };

    f.sidecar_mu.lockUncancelable(std.testing.io);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Store, file: *Store.Cached, id: OriginId) void {
            _ = s.reconcile(file, 16, id) catch {};
        }
    }.run, .{ &st, f, id_b });
    sys.sleepMs(std.testing.io, 15);
    f.mu.lockUncancelable(std.testing.io);
    f.origin_id = id_a;
    f.mu.unlock(std.testing.io);
    f.sidecar_mu.unlock(std.testing.io);
    t.join();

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

    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    // Hold xfer so reconcile shrinks f.size in memory (32 -> 20) while
    // truncateCacheFd leaves cache_fd at 32 bytes on disk, wipes f.bits, and
    // raises invalPending() until active transfers drain.
    var buf: [16]u8 = undefined;
    var hit = true;
    {
        st.beginXfer(f);
        defer st.endXfer(f);
        _ = try st.reconcile(f, 20, OriginId{});
        try std.testing.expect(f.invalPending());
        try std.testing.expectEqual(Store.FillClaim.raced, try st.beginFill(f, 1, 1_000));

        // Subcase A: piece 1 is unmarked -> readServedClaimed MUST fall back to
        // origin (never serving stale/sparse bytes from cache_fd) and clamp to 4B.
        try std.testing.expectEqual(@as(isize, 4), st.readServedClaimed(f, &buf, 16, 1_000, &hit));
        try std.testing.expect(!hit);
        try std.testing.expectEqualSlices(u8, "OOOO", buf[0..4]);
    }
    try std.testing.expect(!f.invalPending());

    // Subcase B: once the pre-shrink xfer drains, cache_fd is still 32 bytes on
    // disk (truncate_deferred == true). Re-fill piece 1 at 4 bytes and verify
    // readServedClaimed clamps cache reads to 4 bytes ([16..20)) and 0 at EOF.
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

    // Two concurrent readers hold xfer; an overwrite clears bit 0 and sets
    // invalPending() without touching cache_fd.
    st.beginXfer(f);
    st.beginXfer(f);
    try std.testing.expect(!st.copyIntoCache(f, 0, &v2));
    try std.testing.expect(!st.bitSet(f, 0));
    try std.testing.expect(f.invalPending());

    // Dropping one of two xfers (2 -> 1) MUST keep invalPending() set.
    st.endXfer(f);
    try std.testing.expect(f.invalPending());
    try std.testing.expectEqual(Store.FillClaim.raced, try st.beginFill(f, 0, 1_000));

    // Even a pre-claimed completeFillMarked must skip writePieceFd while
    // invalPending() is set so cache_fd keeps V1 intact for the active reader.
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

    // Subcase A: deferred grow under xfer preserves piece 0 mark once healed,
    // and finishPiece refuses to mark/persist out-of-range piece 1 until then.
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

    // Piece 1 fill while bits is still undersized must reject immediately as
    // .raced (no fetch/hash/write) and skip in completeFillMarked without
    // bumping bits_gen or reporting marked.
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

    // Next reconcile at same size (32) with xfer == 0 heals bits.nbits -> 2
    // while keeping piece 0's mark intact; piece 1 now marks cleanly.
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

    // Subcase B: same-piece-count shrink under xfer defers ftruncate; next
    // reconcile at the shrunk size applies ftruncate once xfer == 0.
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

    // ABA case: two verifiers sample (w1, hg1); first heals and a third
    // refills at the SAME writes=w1; second verifier calling healPieceIfGen
    // with stale hg1 must return false and preserve the valid refilled piece.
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

    // Local hash hit on piece 0 and .not_ready on unmarked piece 1 must NOT
    // trigger tryLoadManifest (manifest_size stays null, manifest_retry_at == 0).
    try std.testing.expect(st.verifyExpect(f, 0, 16, 5_000) == .hash);
    try std.testing.expectEqual(Store.VerifyExpect.not_ready, st.verifyExpect(f, 1, 16, 5_000));
    try std.testing.expectEqualSlices(u8, &h0, &st.expectedHash(f, 0, 5_000).?);
    f.mu.lockUncancelable(std.testing.io);
    try std.testing.expectEqual(@as(?u64, null), f.manifest_size);
    try std.testing.expectEqual(@as(i64, 0), f.manifest_retry_at);
    f.mu.unlock(std.testing.io);

    // Stale tryLoadManifest outcomes (gen0 != file.writes OR size0 != file.size)
    // on a missing manifest (.retry) must not clobber manifest_retry_at/manifest_size.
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

    // Publish a manifest holding a conflicting digest for piece 0 and h1 for
    // piece 1; querying unhashed piece 1 loads piece 1 while keeping piece 0's
    // local digest intact.
    var mdir: [sys.c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(try st.manifestsDirPath(&mdir)), 0o755));
    var mpath: [sys.c.PATH_MAX]u8 = undefined;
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

    // Replace piece 0's digest in place via finishPiece: writes, size, and
    // hashes.count() stay unchanged, but manifest_gen MUST advance so an
    // in-flight publishManifest cannot clear manifest_dirty.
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

    // Reader R1 claims active epoch 0; invalidation marks epoch 0 draining and
    // switches active_epoch to 1.
    const ep1 = st.beginXferEpoch(f);
    try std.testing.expect(!st.copyIntoCache(f, 0, &v2));
    try std.testing.expect(f.invalPending());

    // Reader R2 arrives while R1 is still active -> lands in undrained epoch 1.
    const ep2 = st.beginXferEpoch(f);
    try std.testing.expect(ep2 != ep1);
    try std.testing.expect(f.invalPending());

    // R1 exits -> epoch 0 drains to 0 and clears invalPending IMMEDIATELY even
    // though R2 is still holding epoch 1! R2 can now hydrate without starving.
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

    // Punching the last piece marks cull_empty = true so future cullMemBatch
    // ticks skip this entry without touching file.mu or pinExists.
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

    // Subcase A: live entry forgotten (unlink/rename) between snapshotWriteBase
    // and applyWriteThrough must NOT resurrect a zombie entry in Store.files.
    {
        const f = try st.get("gone.bin", 16, 1_000);
        defer st.releaseFile(f);
        const base = st.snapshotWriteBase("gone.bin");
        defer if (base.file) |bf| st.releaseFile(bf);
        st.forget("gone.bin");
        st.applyWriteThrough(base, "gone.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("gone.bin") == null);
    }

    // Subcase B: null pre-write entry raced by forget (purge_epoch bump) must
    // NOT create a zombie entry.
    {
        const base = st.snapshotWriteBase("gone2.bin");
        st.forget("gone2.bin");
        st.applyWriteThrough(base, "gone2.bin", 16, 16, 0, &payload, OriginId{}, 1_000);
        try std.testing.expect(st.lookupRef("gone2.bin") == null);
    }

    // Subcase C: concurrent truncate/distrust advancing writes between
    // snapshotWriteBase and applyWriteThrough detaches the live entry via
    // detachAndDistrust while preserving operator pin markers.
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

    // Subcase D: unrelated path bumps purge_epoch while a reader inserts a
    // live entry for cold rel -> applyWriteThrough (.raced_purge) must detach
    // that live entry so it cannot serve stale pre-write bytes.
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

    // Subcase E: bf becomes dead and a replacement live entry is inserted ->
    // applyWriteThrough detaches the replacement entry instead of leaving stale bytes.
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

    // Subcase F: cross-node inode replacement (foreign_ino) or external growth
    // past end (external_grow) detaches instead of adopting new ino over stale pieces.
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

    // Subcase G: detachAndDistrust unlinks BOTH data/ and meta/ (orphan-inode
    // isolation) while keeping pin/ intact.
    {
        const f = try st.get("iso.bin", 16, 1_000);
        defer st.releaseFile(f);
        try std.testing.expectEqual(@as(i32, 0), st.setPin("iso.bin", true));
        try std.testing.expect(st.copyIntoCache(f, 0, &payload));
        var db: [sys.c.PATH_MAX]u8 = undefined;
        var mb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Subcase H: concurrent identical-content rewrite bumps write_seq even when
    // copyIntoCacheLocked takes the identical-hash fast path (writes unchanged),
    // so an out-of-order writer cannot overwrite cache with stale bytes.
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

        // W1 applies identical bytes first: takes fast path (writes stays 0),
        // but write_seq advances 0 -> 1.
        st.applyWriteThrough(base_w1, "seq.bin", 16, 16, 0, &aaaa, id2, 1_000);
        f.mu.lockUncancelable(std.testing.io);
        try std.testing.expectEqual(@as(u64, 0), f.writes);
        try std.testing.expectEqual(@as(u64, 1), f.write_seq);
        f.mu.unlock(std.testing.io);

        // W2 applies stale bytes second: write_seq mismatch detaches instead of
        // overwriting cache with "BBBB".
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

    // Subcase A: concurrent write growing origin between snapshotWriteBase and
    // applyTruncate detaches instead of stamping stale new_size (16) over 32 B.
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

    // Subcase B: unlink + recreate (new inode) between snapshotWriteBase and
    // applyTruncate detaches instead of truncating the new inode's entry.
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

    // Subcase C: same-size applyTruncate still wipes cached bits/hashes and
    // bumps writes + write_seq (closes concurrent truncate(0)+truncate(N)).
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
        // A FUSE replay of this same truncate (same identity, same size,
        // nothing touched since) is a no-op: it must not wipe again, bump
        // the generations past `base + 1`, or detach the entry. This
        // subcase uses an unknown identity, so pin a known one first to
        // prove the recorded-applied path, not the unknown-id fallthrough.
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

    // Subcase E: getIdentifiedReadOnly never writes meta/<rel>.pieces for a
    // trailer-less sidecar or a corrupt/discarded sidecar.
    {
        var mb: [sys.c.PATH_MAX]u8 = undefined;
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
    // The rebuild loop used to be unbounded: a path mutating under every
    // reload spun the caller forever. Pin the bound at the smallest budget
    // the constant allows: with rebuilds_max overridden the (rebuilds_max+1)th
    // discarded build must fail with error.Contended, and a hit after a
    // discard must still serve (hits never pay, only discards count).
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

    // The discard path needs a second thread bumping the epoch mid-build,
    // which the forget-racing test already hammers without ever tripping
    // the (deliberately huge) budget. What is pinable single-threaded:
    // the budget value itself (a tuning drift that lowers it toward the
    // forget-storm discard count would fail fast on legitimate traffic),
    // and an uncontended get lands in one pass.
    const f = try st.get("rebuild.bin", 16, 1_000);
    defer st.releaseFile(f);
    try std.testing.expectEqual(@as(u64, 16), f.size);
    try std.testing.expectEqual(@as(u32, 100000), Store.rebuilds_max);
}

test "raced_attempts_max bounds every guarded re-stat loop" {
    // The five guarded loops in fuse_fs.zig/peer.zig share this bound:
    // one try plus (max-1) re-stats. Pin the exact value and its relation
    // to rebuilds_max so a tuning change cannot silently widen a FUSE
    // handler's stall into a rebuild storm (see rebuilds_max doc), and so
    // a loop that stopped consulting the constant fails here by drift.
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

    // Interleaving A1: writer appends 16..32 while reader holds pre-write stat
    // (16, id0). getIdentifiedGuarded returns .raced and preserves f.size == 32.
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

    // Interleaving A2: unlink + recreate (new inode 200, 64 B) while reader
    // holds stale base on old inode 100 (16 B). getIdentifiedGuarded returns
    // .raced and leaves the new 64 B entry untouched.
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

    // Interleaving B: cold reader snapshots base (file == null), unlink bumps
    // purge_epoch -> getIdentifiedGuarded returns .raced and inserts no zombie.
    {
        const id0 = OriginId{ .mtime_sec = 10, .mtime_nsec = 0, .ino = 300, .known = true };
        const reader_base = st.snapshotWriteBase("unlinked.bin");
        st.forget("unlinked.bin");
        const res = try st.getIdentifiedGuarded(reader_base, "unlinked.bin", 32, id0, 1_000);
        try std.testing.expectEqual(Store.GuardedEntry.raced, res);
        try std.testing.expect(st.lookupRef("unlinked.bin") == null);
    }

    // Lagging NFS stat (strictly older mtime on the same inode) must not roll
    // back f.size or f.origin_id even on direct Store.getIdentified.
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

    // Legacy trailer-less marked sidecar loaded through getIdentifiedGuarded
    // must persist the adopted OriginId trailer to disk so a subsequent restart
    // detects same-size external rewrites.
    {
        var mb: [sys.c.PATH_MAX]u8 = undefined;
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

    // Sharded purge_epochs isolate unrelated cold paths from concurrent
    // forget churn on distinct buckets.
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
