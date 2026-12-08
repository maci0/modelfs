//! Cluster membership over origin-side lease files: walkLeases, publish,
//! refresh, sweep, the /have probe cache, and path scoring (goodput, hops,
//! inflight). IPv4 text helpers (`parseV4`, `isDialableHost`,
//! `dottedQuad`) live in sys.zig, the socket layer.
const std = @import("std");
const proto = @import("proto.zig");
const sys = @import("sys.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const c = sys.c;

pub const Path = struct {
    peer_id: []const u8,
    ip: []const u8,
    port: u16,
    ewma_bps: f64,
    hops: u32,
    inflight: std.atomic.Value(u32) = .init(0),
};

fn hopsBetween(local_ip: []const u8, remote_ip: []const u8) u32 {
    // L2 neighbor heuristic: same IPv4 /24 => 0 hops, else routed.
    var a: [4]u8 = undefined;
    var b: [4]u8 = undefined;
    if (sys.parseV4(local_ip, &a) and sys.parseV4(remote_ip, &b)) {
        if (a[0] == b[0] and a[1] == b[1] and a[2] == b[2]) return 0;
        return 1;
    }
    return 1;
}

/// Path score: goodput / (1+hops) / (1+inflight). ewma_bps at or below 1 B/s
/// is floored to 1 so a zero prior cannot make every path score 0 and leave
/// pickBest with no winner; unprobed paths start at 100 MB/s instead.
/// Non-finite goodputs floor to 1 too: updateGoodput already refuses them,
/// but a +inf here would score +inf and win every pickBest forever, and
/// NaN only reached the floor by accident of the `> 1.0` comparison.
pub fn pathScore(ewma_bps: f64, hops: u32, inflight: u32) f64 {
    const g = if (std.math.isFinite(ewma_bps) and ewma_bps > 1.0) ewma_bps else 1.0;
    return g / (1.0 + @as(f64, hops)) / (1.0 + @as(f64, inflight));
}

pub const PathCand = struct {
    ip: []const u8,
    port: u16,
    ewma_bps: f64,
    hops: u32,
    inflight: u32,
    have: bool,

    pub fn score(self: PathCand) f64 {
        if (!self.have) return 0;
        return pathScore(self.ewma_bps, self.hops, self.inflight);
    }
};

/// Total order for score ties over an (ip, port) address: ip bytes, then
/// port. Candidate lists arrive in lease-directory readdir order (addresses
/// in the publisher's getifaddrs order), so an unspecified tie would let
/// environment enumeration order decide which peer serves a piece; cold
/// clusters start every path at the same prior, making ties the steady state
/// until the first goodput samples land.
pub fn addrTieLess(a_ip: []const u8, a_port: u16, b_ip: []const u8, b_port: u16) bool {
    switch (std.mem.order(u8, a_ip, b_ip)) {
        .lt => return true,
        .gt => return false,
        .eq => return a_port < b_port,
    }
}

/// Total order over live catalog Paths: peer id, then ip, then port.
/// Catalog.refresh sorts the rebuilt list with it so snapshot, probe
/// grouping, and sequential have-cache insertion are a function of the
/// membership set, never of lease-directory readdir or a publisher's
/// getifaddrs / --advertise enumeration order.
fn pathListLess(_: void, a: Path, b: Path) bool {
    switch (std.mem.order(u8, a.peer_id, b.peer_id)) {
        .lt => return true,
        .gt => return false,
        .eq => return addrTieLess(a.ip, a.port, b.ip, b.port),
    }
}

fn candTieLess(a: PathCand, b: PathCand) bool {
    return addrTieLess(a.ip, a.port, b.ip, b.port);
}

/// Addresses published in this node's lease: explicit entries replace
/// auto-detect (parse-defaulted ports follow the listen port). Otherwise
/// every advertised local IP, or loopback when nothing else is available.
/// Canonicalized by (ip, port) so the published lease JSON is a function of
/// the address set, never of getifaddrs or flag enumeration order.
pub fn leaseAddrs(
    gpa: std.mem.Allocator,
    explicit: []const proto.AdvertiseAddr,
    local_ips: []const []const u8,
    eff_port: u16,
) !std.ArrayList(proto.LeaseAddr) {
    var addrs: std.ArrayList(proto.LeaseAddr) = .empty;
    errdefer addrs.deinit(gpa);
    if (explicit.len > 0) {
        for (explicit) |a| {
            try addrs.append(gpa, .{ .ip = a.ip, .port = a.port orelse eff_port, .mbps = 0 });
        }
    } else {
        for (local_ips) |ip| {
            try addrs.append(gpa, .{ .ip = ip, .port = eff_port, .mbps = 0 });
        }
        if (addrs.items.len == 0) {
            try addrs.append(gpa, .{ .ip = "127.0.0.1", .port = eff_port, .mbps = 0 });
        }
    }
    std.mem.sort(proto.LeaseAddr, addrs.items, {}, struct {
        fn lessThan(_: void, a: proto.LeaseAddr, b: proto.LeaseAddr) bool {
            return addrTieLess(a.ip, a.port, b.ip, b.port);
        }
    }.lessThan);
    return addrs;
}

/// Highest score among candidates that have the piece. Null if none. Score
/// ties break by candTieLess so the winner is a function of the candidate
/// set alone, never of the order refresh happened to read the leases in.
pub fn pickBest(cands: []const PathCand) ?usize {
    var best_i: ?usize = null;
    var best_s: f64 = 0;
    for (cands, 0..) |cand, i| {
        if (!cand.have) continue;
        const s = cand.score();
        if (best_i == null or s > best_s or (s == best_s and candTieLess(cand, cands[best_i.?]))) {
            best_i = i;
            best_s = s;
        }
    }
    return best_i;
}

/// Name of the origin-side control directory holding cluster leases
/// (<origin>/.cluster/<id>.json). Hidden from the FUSE mount, peer `/have`
/// and `/data`, and `modelfs pin`; read by `modelfs peers`. Defined in
/// proto, next to the lease document that lives in it and the manifest
/// directory under it, so every layer that names the path agrees on the
/// spelling.
const cluster_dir = proto.cluster_dir;

pub const max_id_bytes: usize = c.NAME_MAX - ".json.tmp".len;

/// True when s is safe to publish as this node's cluster id. The id names
/// the lease file (<origin>/.cluster/<id>.json), is embedded verbatim as a
/// JSON string in that document, and is echoed into logs, so it must be
/// printable ASCII without path separators (lease filename), quote or
/// backslash (would corrupt the JSON for every peer's parser), or a leading
/// dot (walkLeases skips dot files). An id failing this gate would otherwise
/// partition its own node out of peer discovery while NFS fallback hides it.
pub fn validId(s: []const u8) bool {
    if (s.len == 0 or s.len > max_id_bytes) return false;
    if (s[0] == '.') return false;
    for (s) |ch| {
        if (ch < 0x20 or ch > 0x7e) return false;
        if (ch == '/' or ch == '"' or ch == '\\') return false;
    }
    return true;
}

/// Outcome of opening origin/.cluster for a lease walk. Callers interpret
/// missing_dir themselves: Catalog.refresh keeps the previous peer list;
/// `modelfs peers` lists as empty. io_err is a real open failure (EIO,
/// ENOTDIR, EACCES): not an empty cluster, and not a path-too-long skip.
const LeaseWalk = union(enum) { ok, path_too_long, missing_dir, io_err: i32 };

/// Cap on a lease document read from origin/.cluster. formatLease writes
/// into 2048 bytes; this is twice that so a slightly larger co-tenant
/// document still parses, while a multi-megabyte plant is refused.
const lease_file_max: usize = 4096;

/// Walks origin/.cluster, invoking `visitor.visit(name, parsed)` for each
/// `.json` lease that opened and parsed. `name` and `parsed` are valid only
/// for that call: copy anything that outlives it. Dot-prefixed names are
/// skipped (they cannot be a validId lease). Open/read/parse failures are
/// skipped and named. Catalog.refresh and `modelfs peers` share this walk
/// so the O_NOFOLLOW read, skip set, and corrupt-lease handling cannot drift.
pub fn walkLeases(gpa: std.mem.Allocator, origin: []const u8, visitor: anytype) LeaseWalk {
    var dbuf: [sys.c.PATH_MAX]u8 = undefined;
    const dirz = sys.joinZ(&dbuf, origin, cluster_dir) catch return .path_too_long;
    // O_NOFOLLOW: a co-tenant replacing `.cluster` with a symlink would
    // otherwise have this walk parse (and sweepLeases unlink) names under
    // the target. ENOENT stays the missing-dir reading.
    const dir = sys.opendirNoFollow(dirz) orelse {
        const e = sys.errno();
        if (e == c.ENOENT) return .missing_dir;
        // Caller names the failure: Catalog.refresh edge-triggers so a
        // dead origin cannot warn every tick, and `modelfs peers` exits 1
        // instead of printing an empty cluster.
        return .{ .io_err = e };
    };
    defer sys.closedir(dir);

    while (sys.readdir(dir)) |ent| {
        const name = sys.dirName(ent);
        if (name.len == 0 or name[0] == '.') continue;
        if (!std.mem.endsWith(u8, name, ".json")) continue;
        var fbuf: [sys.c.PATH_MAX]u8 = undefined;
        const fp = sys.joinZ(&fbuf, std.mem.span(dirz), name) catch continue;
        var lease_buf: [lease_file_max]u8 = undefined;
        // ENOENT is the normal race against expiry cleanup and stays
        // unnamed; any other open failure (EACCES, ELOOP from a planted
        // symlink) persists across ticks and, left silent, reads exactly
        // like a dead cluster -- so it is named like the read failures
        // below. O_NOFOLLOW: a co-tenant who can plant a .json name must
        // not redirect this read onto a crafted lease outside .cluster.
        var open_errno: i32 = 0;
        const blob = sys.readFileBufNoFollowOpenErrno(&lease_buf, fp, &open_errno) catch |err| switch (err) {
            error.OpenFailed => {
                if (open_errno != c.ENOENT)
                    std.log.warn("lease open failed for {s} (errno {d})", .{ proto.displayName(name), open_errno });
                continue;
            },
            else => {
                std.log.warn("lease read failed for {s}: {t}", .{ proto.displayName(name), err });
                continue;
            },
        };
        const parsed = proto.parseLease(gpa, blob) catch {
            std.log.warn("skipping corrupt lease {s}", .{proto.displayName(name)});
            continue;
        };
        defer parsed.deinit();
        visitor.visit(name, parsed);
    }
    return .ok;
}

/// Slack allowed when reading another node's lease `until`, which is stamped
/// from that node's wall clock and compared against ours. Without it an NTP
/// step, a VM restored from a snapshot, or a box whose RTC drifted expires
/// live peers (publisher ahead of us) or pins dead ones indefinitely
/// (publisher behind us). Half `Catalog.lease_ttl_secs`: wide enough for any
/// step a synchronized cluster can take, narrow enough that a truly dead
/// node still disappears at one TTL plus this margin.
const lease_skew_tolerance_secs: i64 = 15;

/// Whether a lease stamped `until` is still live at this node's
/// `now_sec`, with the cross-machine skew allowance. Every reader of a lease
/// `until` goes through here, so `modelfs peers` and discovery cannot
/// disagree about the same document.
pub fn leaseLive(until: i64, now_sec: i64) bool {
    return until +| lease_skew_tolerance_secs > now_sec;
}

pub const Catalog = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    mu: std.Io.Mutex = .init,
    origin: []const u8,
    self_id: []const u8,
    addrs: []const proto.LeaseAddr,
    /// Bootstrap peers used only while origin/.cluster has no live lease.
    seeds: []const proto.LeaseAddr = &.{},
    local_ips: []const []const u8,
    /// Live paths, sorted by pathListLess (peer_id, then ip, then port):
    /// `refresh` sorts before installing, so equal peer ids are adjacent
    /// (peerCount, collectCachedCands) and snapshot order is a function of
    /// the membership set, not lease readdir order.
    paths: std.ArrayList(Path) = .empty,
    // owned strings for paths
    arena: std.heap.ArenaAllocator,
    have_mu: std.Io.Mutex = .init,
    have_cache: std.ArrayList(HaveEntry) = .empty,
    /// rels with a /have probe in flight. Concurrent fillFromPeers of the
    /// same file share one cluster walk (the same singleflight beginFill
    /// uses per piece): a cold or TTL-expired have cache otherwise probes
    /// every peer once per FUSE worker per piece and saturates the 16
    /// inflight slots. Guarded by have_mu like the have cache. Bounded so
    /// a many-file cold start cannot grow it with the live map.
    probe_inflight: std.ArrayList(ProbeInflight) = .empty,
    /// Signaled under `have_mu` whenever `probeRelease` removes an entry so
    /// concurrent `fillFromPeers` waiters wake immediately instead of polling
    /// with sleeps.
    probe_cond: std.Io.Condition = .init,

    /// Addresses whose /have probe has failed since the peer last answered,
    /// keyed by (ip, port) and guarded by have_mu like the have cache. The
    /// first failure per outage logs peer address plus error class so the
    /// operator pivoting from a climbing probe_err has a journal line naming
    /// the down, PSK-drifted, or wedged node; repeats ride the counter and a
    /// success clears the entry and logs recovery. No TTL: a peer that stays
    /// down logs exactly once until it answers again. Bounded like fetch_down.
    probe_down: std.ArrayList(AddrDown) = .empty,
    /// Atomic mirror of `probe_down.items.len` so `clearProbeDown` skips
    /// locking `have_mu` in the steady state when no peer is marked down.
    probe_down_len: std.atomic.Value(usize) = .init(0),

    /// Addresses whose /data (HTTP) piece fetch failed since the peer last
    /// served a piece, keyed by (ip, port) and guarded by have_mu like the
    /// have cache. Same edge-triggered contract as probe_down: the first
    /// failure per outage logs peer address and error, later failures ride
    /// the fill_err_peer counter, and a successful fetch clears the entry
    /// and logs recovery. A peer that answers /have but fails every /data
    /// (broken cache backend, flaky transfer) would otherwise flood the
    /// journal with one warn per piece. Bounded like probe_down.
    fetch_down: std.ArrayList(AddrDown) = .empty,
    /// Atomic mirror of `fetch_down.items.len` so `clearFetchDown` skips
    /// locking `have_mu` in the steady state when no peer is marked down.
    fetch_down_len: std.atomic.Value(usize) = .init(0),

    /// Last publish write/rename errno (0 on success or a config skip).
    /// discLoop feeds this into Store.noteOriginIo so an idle node with a
    /// dead origin raises origin_down without waiting for a FUSE getattr.
    publish_rc: i32 = 0,
    /// Last refresh walk errno (0 on success, missing dir, or path-too-long).
    refresh_rc: i32 = 0,
    /// Edge-trigger for publish write/rename and refresh walk failures:
    /// a dead origin must not warn every 10 s tick.
    publish_failing: bool = false,
    refresh_failing: bool = false,

    /// /have answers from recent probes, keyed by (rel, ip, port).
    /// fillFromPeers runs once per piece; without this cache a sequential
    /// read of one large model re-probes the whole cluster for every piece
    /// (one connect plus round trip and a full bitmap transfer per peer per
    /// piece). Hits and healthy 404 misses are cached (a 404 is stored as
    /// an empty bitmap): a stale hit can at worst send us to a peer that no
    /// longer has the piece, which the fetch-failure fallback already
    /// handles, and a stale miss delays noticing that peer for one TTL.
    /// Connection failures are never cached, so a down peer is retried on
    /// the next piece.
    const have_ttl_ms: i64 = 2000;
    const have_cache_cap: usize = 32;
    const probe_inflight_cap: usize = 32;

    const ProbeInflight = struct {
        rel: []u8,
    };

    const addr_down_cap: usize = 32;

    /// (ip, port) mark for an edge-triggered outage (probe_down, fetch_down).
    /// probe_down also carries the failed probe's instant so sequential
    /// fills suppress re-dials to a down peer for `probe_backoff_ms`
    /// instead of paying one dial per piece; fetch_down leaves it 0 and
    /// never consults it. No TTL on the log mark itself: a peer that
    /// stays down logs once until it answers again.
    const AddrDown = struct {
        ip: []u8,
        port: u16,
        failed_ms: i64 = 0,
        /// True only for failed /have connections (see `probeBackoffActive`).
        /// A grid mismatch notes the log edge with this false: the peer
        /// answered, so it must never be dial-suppressed.
        suppress: bool = false,
    };

    /// How long a failed /have probe suppresses re-dialing that peer.
    /// Matches the positive have TTL: a sequential fill reuses the same
    /// window for hits, healthy misses, and down peers. Without it a
    /// queue of pieces against a dead peer paid one connect (up to
    /// dial timeout) per piece.
    const probe_backoff_ms: i64 = 2000;

    const HaveEntry = struct {
        rel: []u8,
        ip: []u8,
        port: u16,
        bits: []u8,
        expires_ms: i64,
        /// Piece size the bits are indexed against, as advertised by the
        /// peer; cached so a TTL hit carries the same alignment context a
        /// fresh probe would.
        piece_size: u32 = 0,
    };

    fn freeHaveEntry(gpa: std.mem.Allocator, e: HaveEntry) void {
        gpa.free(e.rel);
        gpa.free(e.ip);
        gpa.free(e.bits);
    }

    /// Index of the (ip, port)-least entry in a probe_down/fetch_down list.
    /// Cap spill uses this so the forgotten address is a function of the
    /// set, never of which worker locked have_mu first. Caller guarantees
    /// len > 0.
    fn downAddrVictim(items: anytype) usize {
        var victim: usize = 0;
        for (items, 0..) |e, i| {
            if (i == 0) continue;
            if (addrTieLess(e.ip, e.port, items[victim].ip, items[victim].port)) victim = i;
        }
        return victim;
    }

    /// True when `a` is the better have-cache eviction victim than `b`.
    /// Expired lines beat live ones; among that class, sooner expiry; then
    /// (rel, ip, port). havePut uses this so a cap spill is a function of
    /// the cached keys and `now_ms`, never of insert order.
    fn haveVictimLess(now_ms: i64, a: HaveEntry, b: HaveEntry) bool {
        const a_dead = now_ms >= a.expires_ms;
        const b_dead = now_ms >= b.expires_ms;
        if (a_dead != b_dead) return a_dead;
        if (a.expires_ms != b.expires_ms) return a.expires_ms < b.expires_ms;
        switch (std.mem.order(u8, a.rel, b.rel)) {
            .lt => return true,
            .gt => return false,
            .eq => return addrTieLess(a.ip, a.port, b.ip, b.port),
        }
    }

    /// Live cache line for (rel, ip, port) at `now_ms`, or null when none
    /// is unexpired. Caller must hold have_mu: the pointer is invalidated
    /// by any havePut that replaces or evicts this key.
    fn haveLookup(self: *Catalog, rel: []const u8, ip: []const u8, port: u16, now_ms: i64) ?*HaveEntry {
        for (self.have_cache.items) |*e| {
            if (e.port != port or !std.mem.eql(u8, e.rel, rel) or !std.mem.eql(u8, e.ip, ip)) continue;
            if (now_ms >= e.expires_ms) return null;
            return e;
        }
        return null;
    }

    /// Owned copy of a fresh /have bitmap for (rel, ip, port), or null when
    /// no unexpired entry exists at `now_ms`, the caller's monotonic-ms
    /// instant: the TTL decision is a pure function of cache state plus
    /// instant, so tests drive expiry virtually instead of sleeping.
    /// Copies under the lock so the entry cannot be replaced or freed
    /// between lookup and use by a concurrent filler.
    pub fn haveGet(self: *Catalog, gpa: std.mem.Allocator, rel: []const u8, ip: []const u8, port: u16, now_ms: i64) ?proto.HaveBits {
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        const e = self.haveLookup(rel, ip, port, now_ms) orelse return null;
        const bits = gpa.dupe(u8, e.bits) catch return null;
        return .{ .bits = bits, .piece_size = e.piece_size };
    }

    /// Whether piece `idx` is present in an unexpired (rel, ip, port) line
    /// whose grid matches `local_piece_size` (unknown advertised size is
    /// assumed aligned). Null means no usable line -- the caller must
    /// probe. Reads the one bit under the lock and copies nothing: sequential
    /// fills of one file used to dupe the whole bitmap per peer per piece
    /// just to test this bit, allocating bytesLen(pieces) on every piece
    /// for the TTL window.
    pub fn haveHas(self: *Catalog, rel: []const u8, ip: []const u8, port: u16, idx: u32, local_piece_size: u32, now_ms: i64) ?bool {
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        const e = self.haveLookup(rel, ip, port, now_ms) orelse return null;
        return (proto.HaveBits{ .bits = e.bits, .piece_size = e.piece_size }).hasPiece(idx, local_piece_size);
    }

    /// First failure for (ip, port) since the last clear: true so the caller
    /// logs once. Repeats return false and ride their counter. Cap eviction
    /// drops the (ip, port)-least entry, so a still-down peer may log once more.
    fn noteAddrDown(self: *Catalog, list: *std.ArrayList(AddrDown), len_atomic: *std.atomic.Value(usize), ip: []const u8, port: u16, now_ms: i64, suppress: bool) bool {
        const gpa = self.gpa;
        self.have_mu.lockUncancelable(self.io);
        defer {
            len_atomic.store(list.items.len, .release);
            self.have_mu.unlock(self.io);
        }
        for (list.items) |*e| {
            if (e.port == port and std.mem.eql(u8, e.ip, ip)) {
                // Repeat failure refreshes the suppression window; the
                // log edge already fired on the first failure.
                if (suppress) e.suppress = true;
                e.failed_ms = now_ms;
                return false;
            }
        }
        if (list.items.len >= addr_down_cap) {
            if (list.items.len == 0) return false;
            const vi = downAddrVictim(list.items);
            gpa.free(list.items[vi].ip);
            _ = list.orderedRemove(vi);
        }
        const ip_own = gpa.dupe(u8, ip) catch return false;
        list.append(gpa, .{ .ip = ip_own, .port = port, .failed_ms = now_ms, .suppress = suppress }) catch {
            gpa.free(ip_own);
            return false;
        };
        return true;
    }

    /// True when an entry was removed so the caller can log recovery.
    fn clearAddrDown(self: *Catalog, list: *std.ArrayList(AddrDown), len_atomic: *std.atomic.Value(usize), ip: []const u8, port: u16) bool {
        if (len_atomic.load(.acquire) == 0) return false;
        const gpa = self.gpa;
        self.have_mu.lockUncancelable(self.io);
        defer {
            len_atomic.store(list.items.len, .release);
            self.have_mu.unlock(self.io);
        }
        for (list.items, 0..) |e, i| {
            if (e.port != port or !std.mem.eql(u8, e.ip, ip)) continue;
            gpa.free(list.items[i].ip);
            _ = list.orderedRemove(i);
            return true;
        }
        return false;
    }

    /// Records a failed /have probe from (ip, port). True only for the first
    /// failure since the peer last answered (the caller logs that one with
    /// address and error class); later failures return false and ride the
    /// probe_err counter, so a dead fleet cannot flood the journal the way
    /// per-piece fetch logs would. Bounded like fetch_down: an entry that
    /// cannot fit evicts the (ip, port)-least line, else is dropped --
    /// worst case a still-down peer logs once more when the eviction
    /// clears its entry. The casualty is a function of the address set,
    /// not of which worker locked have_mu first.
    pub fn noteProbeDown(self: *Catalog, ip: []const u8, port: u16) bool {
        return self.noteAddrDown(&self.probe_down, &self.probe_down_len, ip, port, sys.monoMs(self.io), true);
    }

    /// Log edge for a healthy peer whose /have grid mismatches ours. Same
    /// once-per-outage warn as `noteProbeDown`, but never sets the dial
    /// suppression flag: the peer answered.
    pub fn noteProbeMismatch(self: *Catalog, ip: []const u8, port: u16) bool {
        return self.noteAddrDown(&self.probe_down, &self.probe_down_len, ip, port, sys.monoMs(self.io), false);
    }

    /// Whether a failed /have probe to (ip, port) at `now_ms` is still
    /// inside the suppression window: the caller treats the peer as
    /// "does not have this piece" without dialing. Cleared by any
    /// successful probe (`clearProbeDown`).
    pub fn probeBackoffActive(self: *Catalog, ip: []const u8, port: u16, now_ms: i64) bool {
        if (self.probe_down_len.load(.acquire) == 0) return false;
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        for (self.probe_down.items) |e| {
            if (e.port == port and std.mem.eql(u8, e.ip, ip))
                return e.suppress and now_ms < e.failed_ms +| probe_backoff_ms;
        }
        return false;
    }

    /// True when a /have probe-down mark was removed so the caller can log
    /// recovery.
    pub fn clearProbeDown(self: *Catalog, ip: []const u8, port: u16) bool {
        return self.clearAddrDown(&self.probe_down, &self.probe_down_len, ip, port);
    }

    /// Records a failed /data (HTTP) piece fetch from (ip, port). True only
    /// for the first failure since the peer last served a piece (the caller
    /// logs that one with address and error); later failures return false
    /// and ride the fill_err_peer counter, so a peer that answers /have but
    /// fails every /data cannot flood the journal the way per-piece fetch
    /// logs would. Bounded like probe_down: an entry that cannot fit evicts
    /// the (ip, port)-least line, else is dropped -- worst case a
    /// still-failing peer logs once more when the eviction clears its
    /// entry. Same total order as probe_down, so insert order cannot pick
    /// the casualty.
    pub fn noteFetchDown(self: *Catalog, ip: []const u8, port: u16) bool {
        return self.noteAddrDown(&self.fetch_down, &self.fetch_down_len, ip, port, 0, false);
    }

    /// True when a /data fetch-down mark was removed so the caller can log
    /// recovery.
    pub fn clearFetchDown(self: *Catalog, ip: []const u8, port: u16) bool {
        return self.clearAddrDown(&self.fetch_down, &self.fetch_down_len, ip, port);
    }

    /// Caches one /have answer: a 200 bitmap, or a healthy 404 stored as
    /// an empty field so the next piece of this file does not re-dial a
    /// peer that already said it has nothing. Connection failures must not
    /// reach here; a down peer is retried on the next piece. `now_ms` is
    /// the caller's monotonic-ms instant (see haveGet).
    pub fn havePut(self: *Catalog, rel: []const u8, ip: []const u8, port: u16, bits: []const u8, piece_size: u32, now_ms: i64) void {
        const gpa = self.gpa;
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        for (self.have_cache.items, 0..) |*e, i| {
            if (e.port != port or !std.mem.eql(u8, e.rel, rel) or !std.mem.eql(u8, e.ip, ip)) continue;
            if (e.bits.len == bits.len) {
                @memcpy(e.bits, bits);
            } else {
                const b = gpa.dupe(u8, bits) catch {
                    // OOM drops the cache line rather than keeping stale bits.
                    freeHaveEntry(gpa, self.have_cache.orderedRemove(i));
                    return;
                };
                gpa.free(e.bits);
                e.bits = b;
            }
            e.expires_ms = now_ms +| have_ttl_ms;
            e.piece_size = piece_size;
            return;
        }
        if (self.have_cache.items.len >= have_cache_cap) {
            // Evict expired first, else the soonest to expire. Equal
            // expires_ms is the steady state for one fill: probe workers
            // stamp every fresh line with the same now_ms, so array order
            // would otherwise be which worker won the have_mu race -- OS
            // scheduling choosing the casualty. Ties break by (rel, ip,
            // port), a function of the cached key set alone.
            var victim: usize = 0;
            for (self.have_cache.items, 0..) |e, i| {
                if (i == 0) continue;
                if (haveVictimLess(now_ms, e, self.have_cache.items[victim])) victim = i;
            }
            freeHaveEntry(gpa, self.have_cache.orderedRemove(victim));
        }
        const rel_own = gpa.dupe(u8, rel) catch return;
        const ip_own = gpa.dupe(u8, ip) catch {
            gpa.free(rel_own);
            return;
        };
        const bits_own = gpa.dupe(u8, bits) catch {
            gpa.free(ip_own);
            gpa.free(rel_own);
            return;
        };
        self.have_cache.append(gpa, .{
            .rel = rel_own,
            .ip = ip_own,
            .port = port,
            .bits = bits_own,
            .expires_ms = now_ms +| have_ttl_ms,
            .piece_size = piece_size,
        }) catch {
            gpa.free(bits_own);
            gpa.free(ip_own);
            gpa.free(rel_own);
        };
    }

    pub const ProbeClaim = enum { claimed, busy, overflow };

    pub fn probeTryClaim(self: *Catalog, rel: []const u8) ProbeClaim {
        const gpa = self.gpa;
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        for (self.probe_inflight.items) |e| {
            if (std.mem.eql(u8, e.rel, rel)) return .busy;
        }
        if (self.probe_inflight.items.len >= probe_inflight_cap) return .overflow;
        const rel_own = gpa.dupe(u8, rel) catch return .overflow;
        self.probe_inflight.append(gpa, .{ .rel = rel_own }) catch {
            gpa.free(rel_own);
            return .overflow;
        };
        return .claimed;
    }

    pub fn probeRelease(self: *Catalog, rel: []const u8) void {
        const gpa = self.gpa;
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        for (self.probe_inflight.items, 0..) |e, i| {
            if (!std.mem.eql(u8, e.rel, rel)) continue;
            gpa.free(self.probe_inflight.items[i].rel);
            _ = self.probe_inflight.orderedRemove(i);
            self.probe_cond.broadcast(self.io);
            return;
        }
    }

    /// Blocks until `rel` leaves `probe_inflight` or `timeout_ms` elapses.
    /// Uses `probe_cond.waitTimeout` through the injected `Io` so concurrent
    /// `fillFromPeers` waiters wake immediately on `probeRelease` without
    /// sleep polling while honoring the bounded singleflight wait ceiling.
    /// The condition is broadcast-only (`probeRelease`), so one wait can
    /// wake after the owner already released and returned; the loop
    /// re-checks membership (and the deadline) each wake, which also keeps
    /// a spurious wake from ending the wait early. Callers still bound the
    /// total by `probe_wait_max_ms` in `fillFromPeers` (`src/peer.zig`).
    pub fn probeWait(self: *Catalog, rel: []const u8, timeout_ms: i64) void {
        if (timeout_ms <= 0) return;
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        var remain_ms = timeout_ms;
        while (remain_ms > 0) {
            var in_flight = false;
            for (self.probe_inflight.items) |e| {
                if (std.mem.eql(u8, e.rel, rel)) {
                    in_flight = true;
                    break;
                }
            }
            if (!in_flight) return;
            const start_ms = sys.monoMs(self.io);
            self.probe_cond.waitTimeout(self.io, &self.have_mu, .{
                .duration = .{ .raw = .fromMilliseconds(remain_ms), .clock = .awake },
            }) catch {};
            remain_ms -|= sys.monoMs(self.io) -| start_ms;
        }
    }

    /// IPv4 dotted-quad cap (INET_ADDRSTRLEN minus the NUL). pushPath only
    /// admits parseV4 addresses, so every live path fits.
    pub const ip4_text_max: usize = 15;

    /// Stack bound for collectCachedCands: a fleet well past this falls
    /// through to the allocating probe path instead of truncating.
    pub const cached_cand_cap: usize = 64;

    /// Fills `out` with one PathCand per live path using only unexpired
    /// /have cache lines. ip slices alias `ip_buf[i][0..]` for cand i.
    /// Null when any unique peer_id has no cache line (caller must probe)
    /// or when the live list does not fit `out`/`ip_buf`. An empty return
    /// is a fully-answered empty cluster, not a miss.
    pub fn collectCachedCands(
        self: *Catalog,
        rel: []const u8,
        idx: u32,
        local_piece_size: u32,
        now_ms: i64,
        out: []PathCand,
        ip_buf: [][ip4_text_max]u8,
    ) ?[]PathCand {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.have_mu.lockUncancelable(self.io);
        defer self.have_mu.unlock(self.io);
        const paths = self.paths.items;
        if (paths.len > out.len or paths.len > ip_buf.len) return null;
        var n: usize = 0;
        var last_peer_id: ?[]const u8 = null;
        var last_answered: ?bool = null;
        for (paths, 0..) |p, pi| {
            if (p.ip.len > ip4_text_max) return null;
            var answered: ?bool = null;
            if (last_peer_id) |lpid| {
                if (std.mem.eql(u8, lpid, p.peer_id)) {
                    answered = last_answered;
                }
            }
            if (answered == null) {
                // Sorted by peer_id (see `paths`), so this peer's entries
                // are the contiguous run starting at pi: scan only that
                // run for a cache line instead of rescanning every path
                // from zero for each peer.
                for (paths[pi..]) |q| {
                    if (!std.mem.eql(u8, q.peer_id, p.peer_id)) break;
                    if (self.haveLookup(rel, q.ip, q.port, now_ms)) |e| {
                        answered = (proto.HaveBits{ .bits = e.bits, .piece_size = e.piece_size }).hasPiece(idx, local_piece_size);
                        break;
                    }
                }
                if (answered == null) return null;
                last_peer_id = p.peer_id;
                last_answered = answered;
            }
            @memcpy(ip_buf[n][0..p.ip.len], p.ip);
            out[n] = .{
                .ip = ip_buf[n][0..p.ip.len],
                .port = p.port,
                .ewma_bps = p.ewma_bps,
                .hops = p.hops,
                .inflight = p.inflight.load(.monotonic),
                .have = answered.?,
            };
            n += 1;
        }
        return out[0..n];
    }

    /// Lease files are claims on shared NFS storage; without a teardown path
    /// one file per node id ever seen accumulates there forever. Nodes
    /// republish every discovery tick, so mtime age identifies dead claimants
    /// without parsing untrusted JSON. Age is measured against this node's
    /// own lease mtime on that filesystem (the origin/NAS clock), not against
    /// CLOCK_REALTIME on the spark: a NAS minutes behind the nodes would
    /// otherwise make every live peer look idle and unlink their leases.
    const sweep_min_age_secs: i64 = 300;

    pub fn init(
        gpa: std.mem.Allocator,
        io: std.Io,
        origin: []const u8,
        self_id: []const u8,
        addrs: []const proto.LeaseAddr,
        local_ips: []const []const u8,
        seeds: []const proto.LeaseAddr,
    ) Catalog {
        return .{
            .gpa = gpa,
            .io = io,
            .origin = origin,
            .self_id = self_id,
            .addrs = addrs,
            .seeds = seeds,
            .local_ips = local_ips,
            .arena = std.heap.ArenaAllocator.init(gpa),
        };
    }

    pub fn deinit(self: *Catalog) void {
        for (self.have_cache.items) |e| freeHaveEntry(self.gpa, e);
        self.have_cache.deinit(self.gpa);
        for (self.probe_inflight.items) |e| self.gpa.free(e.rel);
        self.probe_inflight.deinit(self.gpa);
        for (self.probe_down.items) |e| self.gpa.free(e.ip);
        self.probe_down.deinit(self.gpa);
        for (self.fetch_down.items) |e| self.gpa.free(e.ip);
        self.fetch_down.deinit(self.gpa);
        self.paths.deinit(self.gpa);
        self.arena.deinit();
    }

    /// Appends one address as a Path, duping id/ip into the given arena.
    /// The arena owns the dupes; on failure the entry is simply skipped.
    /// Addresses failing the dotted-quad gate are skipped too: every dialer
    /// inet_pton's the ip field, so a non-quad could never be reached, and
    /// lease ips arrive as other nodes' JSON off shared NFS storage -- an
    /// arbitrary string here would otherwise ride the fetch-failure log
    /// line (its CR/LF or terminal escapes included) while dialing it. The
    /// gate accepts digits and dots only, so nothing unprintable survives
    /// it; legitimate publishers emit inet_ntop output, never hostnames
    /// (--advertise refuses those at the flag for the same reason). Port 0
    /// is the same class as a non-quad: --listen/--advertise/--seed already
    /// refuse it (an ephemeral bind whose lease would still advertise 0),
    /// and a planted lease with port 0 is undialable, so it must not occupy
    /// a path slot that fillFromPeers will burn a dial-timeout on.
    fn pushPath(
        self: *Catalog,
        list: *std.ArrayList(Path),
        arena: std.mem.Allocator,
        peer_id: []const u8,
        addr: proto.LeaseAddr,
    ) void {
        var quad: [4]u8 = undefined;
        if (!sys.parseV4(addr.ip, &quad)) return;
        if (addr.port == 0) return;
        // Same destination gate shouldAdvertise applies to our own NICs:
        // parseV4 admits 0.0.0.0 and 255.255.255.255, and neither is a peer
        // -- a planted lease naming one must not occupy a path slot that
        // fillFromPeers will burn a dial-timeout on.
        if (!sys.isDialableHost(&quad)) return;
        const id = arena.dupe(u8, peer_id) catch return;
        const ip = arena.dupe(u8, addr.ip) catch return;
        var hops: u32 = 1;
        for (self.local_ips) |lip| {
            hops = @min(hops, hopsBetween(lip, ip));
        }
        // Unprobed paths (mbps 0) start from a neutral prior instead of 0,
        // which pathScore would treat as "never pick".
        const prior_bps = if (addr.mbps == 0)
            1e8
        else
            @as(f64, addr.mbps) * 1_000_000.0 / 8.0;
        list.append(self.gpa, .{
            .peer_id = id,
            .ip = ip,
            .port = addr.port,
            .ewma_bps = prior_bps,
            .hops = hops,
        }) catch return;
    }

    fn clusterDir(self: *const Catalog, buf: []u8) ![*:0]u8 {
        return sys.joinZ(buf, self.origin, cluster_dir);
    }

    /// Lease lifetime in seconds: several discovery ticks wide, so one
    /// missed republish does not expire this node out of every peer's list.
    const lease_ttl_secs: i64 = 30;

    /// Combined origin errno of the last publish+refresh pair: publish
    /// write/rename first, else the refresh walk. 0 means both succeeded
    /// or skipped for a config reason (path too long, missing dir).
    pub fn originErrno(self: *const Catalog) i32 {
        if (self.publish_rc != 0) return self.publish_rc;
        return self.refresh_rc;
    }

    fn notePublishFail(self: *Catalog, zpath: [*:0]const u8, rc: i32) void {
        self.publish_rc = rc;
        if (!self.publish_failing)
            std.log.warn("lease publish failed at {s} (errno {d})", .{ zpath, -rc });
        self.publish_failing = true;
    }

    fn notePublishOk(self: *Catalog) void {
        self.publish_rc = 0;
        if (self.publish_failing) std.log.info("lease publish recovered", .{});
        self.publish_failing = false;
    }

    /// Publishes this node's lease with `until = now_sec + lease_ttl_secs`.
    /// The caller's wall-clock instant (epoch seconds: leases are compared
    /// across machines) keeps the document a pure function of state plus
    /// instant, so tests pin the exact expiry instead of racing a second
    /// boundary between two clock reads.
    pub fn publish(self: *Catalog, now_sec: i64) void {
        // A node whose lease never lands disappears from the cluster for
        // every other peer; every skip below must reach the operator's log.
        // Config skips (path too long) are not origin I/O: they leave
        // publish_rc at 0 so they cannot raise origin_down.
        var dbuf: [sys.c.PATH_MAX]u8 = undefined;
        const dir = self.clusterDir(&dbuf) catch {
            std.log.warn("lease publish skipped: origin path too long ({s})", .{self.origin});
            self.publish_rc = 0;
            return;
        };
        var fbuf: [sys.c.PATH_MAX]u8 = undefined;
        const path = sys.joinZ(&fbuf, std.mem.span(dir), self.self_id) catch {
            std.log.warn("lease publish skipped: id \"{s}\" does not fit the lease path", .{self.self_id});
            self.publish_rc = 0;
            return;
        };
        // <id>.json, staged through <id>.json.tmp + rename
        var with: [sys.c.PATH_MAX]u8 = undefined;
        const zpath = sys.appendExt(&with, path, ".json") catch {
            std.log.warn("lease publish skipped: id \"{s}\" does not fit the lease path", .{self.self_id});
            self.publish_rc = 0;
            return;
        };
        var json_buf: [2048]u8 = undefined;
        const until = now_sec +| lease_ttl_secs;
        const json = proto.formatLease(&json_buf, self.self_id, until, self.addrs) catch |err| {
            // WriteFailed is the historical (addresses do not fit) case;
            // LeaseStringUnclean is the defense-in-depth gate formatLease
            // now enforces itself. Name whichever fired.
            std.log.warn("lease publish skipped ({t})", .{err});
            self.publish_rc = 0;
            return;
        };

        var tmp: [sys.c.PATH_MAX]u8 = undefined;
        const ztmp = sys.appendExt(&tmp, zpath, ".tmp") catch {
            std.log.warn("lease publish skipped: id \"{s}\" does not fit the lease path", .{self.self_id});
            self.publish_rc = 0;
            return;
        };
        // O_NOFOLLOW: the .cluster dir is shared NFS storage, and a symlink
        // planted at our staging name would redirect this truncate-and-write.
        // The parent directory is created only when the first write misses it
        // (same shape as store.writeFileMakingParent): an unconditional mkdirAll
        // here cost one failed mkdir per path component on the origin -- NFS
        // round trips -- from every node on every discovery tick for the life
        // of the cluster. A parent that cannot be created surfaces as the
        // retried write's errno below.
        var w = sys.writeFileNoFollow(ztmp, json);
        if (w == -c.ENOENT) {
            _ = sys.mkdirAll(std.mem.span(dir), 0o755);
            w = sys.writeFileNoFollow(ztmp, json);
        }
        if (w != 0) {
            // Staging file may exist from a partial write; leave none behind.
            // A retry every tick would refresh mtime, so sweepLeases would
            // never age it out.
            _ = sys.unlink(ztmp);
            self.notePublishFail(zpath, w);
            return;
        }
        const re = sys.rename(ztmp, zpath);
        if (re != 0) {
            _ = sys.unlink(ztmp);
            self.notePublishFail(zpath, re);
            return;
        }
        self.notePublishOk();
    }

    /// Rebuilds the peer list from origin/.cluster, dropping leases expired
    /// at `now_sec` per leaseLive (the caller's wall-clock instant, as in
    /// publish). One
    /// sample per tick: every expiry decision below sees the same instant
    /// instead of drifting across the directory walk.
    pub fn refresh(self: *Catalog, now_sec: i64) void {
        const Acc = struct {
            cat: *Catalog,
            now_sec: i64,
            arena: std.mem.Allocator,
            paths: *std.ArrayList(Path),

            pub fn visit(acc: *@This(), _: []const u8, parsed: std.json.Parsed(proto.Lease)) void {
                const lease = parsed.value;
                if (!leaseLive(lease.until, acc.now_sec)) return;
                if (std.mem.eql(u8, lease.id, acc.cat.self_id)) return;
                // Publish-side validId is ASCII without quote/slash/controls;
                // incoming JSON is not. A planted document with
                // `"id":"spark1\u200b"` (JSON `\u200b`) or `"id":"caf\u00e9"`
                // would otherwise become a distinct catalog key that renders
                // as the unadorned name. Skip like expired and self.
                if (!validId(lease.id)) return;
                for (lease.addrs) |a| {
                    acc.cat.pushPath(acc.paths, acc.arena, lease.id, a);
                }
            }
        };

        var new_arena = std.heap.ArenaAllocator.init(self.gpa);
        var new_paths: std.ArrayList(Path) = .empty;
        var acc: Acc = .{
            .cat = self,
            .now_sec = now_sec,
            .arena = new_arena.allocator(),
            .paths = &new_paths,
        };
        switch (walkLeases(self.gpa, self.origin, &acc)) {
            .ok => {
                self.refresh_rc = 0;
                if (self.refresh_failing) std.log.info("cluster leases recovered at {s}/{s}", .{ self.origin, cluster_dir });
                self.refresh_failing = false;
            },
            .path_too_long => {
                new_paths.deinit(self.gpa);
                new_arena.deinit();
                // Config, not origin I/O: keep the last known membership
                // and leave refresh_rc at 0 so this cannot raise origin_down.
                self.refresh_rc = 0;
                if (!self.refresh_failing)
                    std.log.warn("cluster lease path too long at {s}/{s}; keeping previous peer list", .{ self.origin, cluster_dir });
                self.refresh_failing = true;
                return;
            },
            .missing_dir => {
                self.refresh_rc = 0;
                if (self.peerCount() != 0) {
                    new_paths.deinit(self.gpa);
                    new_arena.deinit();
                    if (!self.refresh_failing)
                        std.log.warn("cluster leases unreadable at {s}/{s}; keeping previous peer list", .{ self.origin, cluster_dir });
                    self.refresh_failing = true;
                    return;
                }
                self.refresh_failing = false;
            },
            .io_err => |e| {
                new_paths.deinit(self.gpa);
                new_arena.deinit();
                self.refresh_rc = -e;
                if (!self.refresh_failing)
                    std.log.warn("cluster leases unreadable at {s}/{s} (errno {d}); keeping previous peer list", .{ self.origin, cluster_dir, e });
                self.refresh_failing = true;
                return;
            },
        }

        // Bootstrap: until any live lease shows up on the origin, dial the
        // static seeds passed via --seed so a cold cluster can still find
        // its first peers. Seeds are keyed by address, not by node id.
        if (new_paths.items.len == 0) {
            for (self.seeds) |s| {
                self.pushPath(&new_paths, new_arena.allocator(), s.ip, s);
            }
        }

        // Membership set, not directory walk: readdir of origin/.cluster
        // and each lease's addrs array (the publisher's getifaddrs order)
        // must not decide snapshot, probe-group, or sequential have-cache
        // insertion order. pathListLess is a total order, so equal keys
        // (same peer, same address) keep either relative placement.
        std.mem.sort(Path, new_paths.items, {}, pathListLess);

        // Lease refresh replaces membership, not measurements: EWMA goodput
        // and in-flight transfer counts are properties of an address,
        // learned from the fetches since the last publish/refresh tick.
        // Rebuilding paths from cold lease priors every tick would reset
        // pathScore ten seconds after every measurement, re-bunching fetches
        // onto slow or busy peers, so a surviving (ip, port) carries its
        // numbers into the new list.
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (new_paths.items) |*np| {
            for (self.paths.items) |op| {
                if (op.port == np.port and std.mem.eql(u8, op.ip, np.ip)) {
                    np.ewma_bps = op.ewma_bps;
                    np.inflight.store(op.inflight.load(.monotonic), .monotonic);
                    break;
                }
            }
        }
        var old_arena = self.arena;
        var old_paths = self.paths;
        self.arena = new_arena;
        self.paths = new_paths;
        old_paths.deinit(self.gpa);
        old_arena.deinit();
    }

    /// Removes stale external claims from origin/.cluster: lease files whose
    /// mtime is older than sweep_min_age_secs relative to this node's own
    /// lease mtime on that filesystem (a live node rewrites its lease every
    /// publish tick) and abandoned .tmp staging files from crashed publishes.
    /// Our own lease is never swept even when our own writes are failing;
    /// that state must stay visible in the log, not vanish quietly. Without
    /// an own lease file there is no origin-clock reference and the sweep
    /// skips the tick (see sweepCutoff).
    pub fn sweepLeases(self: *Catalog) void {
        var dbuf: [sys.c.PATH_MAX]u8 = undefined;
        const dirz = self.clusterDir(&dbuf) catch return;
        const cutoff = self.sweepCutoff(dirz) orelse return;
        self.sweepDir(dirz, cutoff.sec, cutoff.nsec, .leases);

        // The manifests dir is swept too, not just the cluster dir. A
        // manifest publish stages as `<hex>.tmp.<pid>.<seq>` and renames it,
        // and a crash between the two leaves the staging file on shared origin
        // storage forever: the name carries a fresh pid and publish ordinal
        // every time, so no later publish reuses or overwrites it. Without
        // this the dir grows by one file per (model, crashing node) forever.
        var mbuf: [sys.c.PATH_MAX]u8 = undefined;
        const mdirz = sys.joinZ(&mbuf, std.mem.span(dirz), proto.manifests_dir_leaf) catch return;
        self.sweepDir(mdirz, cutoff.sec, cutoff.nsec, .staging);
    }

    /// Which names one sweep round will consider.
    const SweepKind = enum {
        /// Cluster dir: lease `<id>.json` (never our own) plus any `.tmp`.
        leases,
        /// Manifests dir: staging temp names only (isStagingName). Published
        /// manifests are named by content hash and carry no extension, so they
        /// are never touched.
        staging,
    };

    /// True for the manifest publish temp `Store.publishManifest` stages:
    /// `<hex>.tmp.<pid>.<seq>`, or bare `<hex>.tmp` if the ordinal did not fit
    /// its buffer. The marker is therefore `.tmp` or `.tmp.<digits>`, and the
    /// name does not end in `.tmp`: a suffix test alone never matches, and the
    /// staging sweep silently collected nothing. Requiring a lowercase-hex
    /// prefix and digits-only suffix keeps a planted name of any other shape
    /// out of the unlink set.
    fn isStagingName(name: []const u8) bool {
        const mark = std.mem.find(u8, name, ".tmp") orelse return false;
        const prefix = name[0..mark];
        if (prefix.len == 0) return false;
        for (prefix) |ch| {
            // Hex, not lowercase letters, and no uppercase: a manifest name is
            // a 64-char lowercase blake3 hex digest, so ten of its sixteen
            // symbols are digits. Testing isLower alone rejected every real
            // staging name and the sweep collected nothing, which is the
            // failure this predicate exists to prevent.
            if (!std.ascii.isHex(ch) or std.ascii.isUpper(ch)) return false;
        }
        const tail = name[mark + ".tmp".len ..];
        if (tail.len == 0) return true;
        if (tail[0] != '.') return false;
        for (tail[1..]) |ch| {
            if (!std.ascii.isDigit(ch) and ch != '.') return false;
        }
        return tail.len > 1;
    }

    fn sweepDir(self: *Catalog, dirz: [*:0]const u8, cutoff_sec: i64, cutoff_nsec: i64, kind: SweepKind) void {
        // Same O_NOFOLLOW directory open as walkLeases: following a planted
        // `.cluster` symlink would unlink names under the target.
        const dir = sys.opendirNoFollow(dirz) orelse return;
        defer sys.closedir(dir);

        // Collect then sort: NFS readdir order must not decide which stale
        // claim is unlinked first. A crash mid-sweep would otherwise leave
        // a remainder that is a function of directory cookies, not of the
        // name set -- the same reason reapIdle sorts equally idle entries.
        // OOM mid-collect skips the tick rather than unlinking a partial,
        // readdir-dependent subset; the next discovery pass retries.
        var names: std.ArrayList([]u8) = .empty;
        defer {
            for (names.items) |n| self.gpa.free(n);
            names.deinit(self.gpa);
        }
        while (sys.readdir(dir)) |ent| {
            const name = sys.dirName(ent);
            if (name.len == 0 or name[0] == '.') continue;
            if (std.mem.endsWith(u8, name, ".json")) {
                if (kind != .leases) continue;
                if (std.mem.eql(u8, name[0 .. name.len - ".json".len], self.self_id)) continue;
            } else {
                const matched = switch (kind) {
                    .leases => std.mem.endsWith(u8, name, ".tmp"),
                    .staging => isStagingName(name),
                };
                if (!matched) continue;
            }
            const owned = self.gpa.dupe(u8, name) catch return;
            names.append(self.gpa, owned) catch {
                self.gpa.free(owned);
                return;
            };
        }
        std.mem.sort([]u8, names.items, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);

        for (names.items) |name| {
            var fbuf: [sys.c.PATH_MAX]u8 = undefined;
            const fp = sys.joinZ(&fbuf, std.mem.span(dirz), name) catch continue;
            var st: c.struct_stat = undefined;
            if (sys.lstatPath(fp, &st) != 0) continue;
            // Full (sec, nsec) order, matching OriginId.stampLess: a
            // whole-second cutoff swept a stamp up to 1 s younger than
            // sweep_min_age_secs whenever the cutoff second carried a
            // sub-second part (own lease at T+0.9, candidate at
            // T-300+0.95 read as older than the T-300+0.9 cutoff).
            if (st.st_mtim.tv_sec > cutoff_sec) continue;
            if (st.st_mtim.tv_sec == cutoff_sec and @as(i64, @intCast(st.st_mtim.tv_nsec)) > cutoff_nsec) continue;
            // Every node runs this sweep each discovery tick, so a stale
            // claim usually has several removers racing: losing the race is
            // ENOENT between our stat above and the unlink, and that is the
            // swept outcome already reached, not a failure. Only a real
            // unlink error gets an operator line (same policy as store.zig's
            // unlinkOrWarn); the info line stays tied to actually sweeping.
            const urc = sys.unlink(fp);
            if (urc != 0) {
                if (urc != -c.ENOENT) {
                    const what = if (kind == .leases) "cluster lease" else "manifest staging file";
                    std.log.warn("sweep unlink failed for stale {s} {s} (errno {d})", .{ what, proto.displayName(name), -urc });
                }
                continue;
            }
            if (kind == .leases) {
                std.log.info("swept stale cluster lease {s}", .{proto.displayName(name)});
            } else {
                std.log.info("swept abandoned manifest staging file {s}", .{proto.displayName(name)});
            }
        }
    }

    /// Cutoff instant for sweepLeases: this node's own lease mtime on the
    /// origin filesystem minus sweep_min_age_secs, so NAS/spark clock skew
    /// cannot make live peers look idle. No cutoff when that file is
    /// missing: its mtime is the only clock on this shared filesystem we
    /// can compare mtimes against, and a wall-clock fallback would let a
    /// skewed NAS clock or a reboot clock step unlink live peers instead.
    fn sweepCutoff(self: *const Catalog, dirz: [*:0]const u8) ?struct { sec: i64, nsec: i64 } {
        var ibuf: [sys.c.PATH_MAX]u8 = undefined;
        const ipath = sys.joinZ(&ibuf, std.mem.span(dirz), self.self_id) catch return null;
        var ebuf: [sys.c.PATH_MAX]u8 = undefined;
        const zown = sys.appendExt(&ebuf, ipath, ".json") catch return null;
        var ost: c.struct_stat = undefined;
        if (sys.lstatPath(zown, &ost) != 0) return null;
        return .{ .sec = ost.st_mtim.tv_sec -| sweep_min_age_secs, .nsec = @intCast(ost.st_mtim.tv_nsec) };
    }

    pub fn snapshot(self: *Catalog, gpa: std.mem.Allocator) ![]Path {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var out: std.ArrayList(Path) = .empty;
        errdefer {
            for (out.items) |p| {
                gpa.free(p.peer_id);
                gpa.free(p.ip);
            }
            out.deinit(gpa);
        }
        // One grow up front instead of log-many realloc+copy as the list
        // fills: snapshot runs per probe walk.
        try out.ensureTotalCapacity(gpa, self.paths.items.len);
        for (self.paths.items) |p| {
            // Own each string before the struct literal: a failed ip dupe must
            // free the id copy instead of leaking it past the errdefer above
            // (which only sees appended items).
            const peer_id = try gpa.dupe(u8, p.peer_id);
            errdefer gpa.free(peer_id);
            const ip = try gpa.dupe(u8, p.ip);
            errdefer gpa.free(ip);
            try out.append(gpa, .{
                .peer_id = peer_id,
                .ip = ip,
                .port = p.port,
                .ewma_bps = p.ewma_bps,
                .hops = p.hops,
                .inflight = .init(p.inflight.load(.monotonic)),
            });
        }
        return out.toOwnedSlice(gpa);
    }

    /// Releases a slice returned by snapshot. Must be the allocator snapshot
    /// was called with.
    pub fn freeSnapshot(gpa: std.mem.Allocator, paths: []Path) void {
        for (paths) |p| {
            gpa.free(p.peer_id);
            gpa.free(p.ip);
        }
        gpa.free(paths);
    }

    /// Unique peer ids currently in the path list. Allocation-free so the
    /// discovery tick can log membership changes without a snapshot.
    /// O(paths): `refresh` sorts the installed list by pathListLess
    /// (peer_id first) before assigning `self.paths`, so equal peer ids
    /// are adjacent and only the previous entry needs comparing. The old
    /// rescan of `items[0..i]` per entry made this O(paths^2) on every
    /// status tick.
    pub fn peerCount(self: *Catalog) u32 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var n: u32 = 0;
        for (self.paths.items, 0..) |p, i| {
            if (i > 0 and std.mem.eql(u8, self.paths.items[i - 1].peer_id, p.peer_id)) continue;
            n += 1;
        }
        return n;
    }

    test "snapshot frees both strings when any allocation fails" {
        const gpa = std.testing.allocator;
        const addrs = [_]proto.LeaseAddr{};
        var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &addrs, &.{}, &.{});
        defer cat.deinit();
        try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.1", .port = 1, .ewma_bps = 0, .hops = 0 });
        try cat.paths.append(gpa, .{ .peer_id = "b", .ip = "10.0.0.2", .port = 2, .ewma_bps = 0, .hops = 0 });

        const Runner = struct {
            fn run(alloc: std.mem.Allocator, catalog: *Catalog) !void {
                const snap = try catalog.snapshot(alloc);
                Catalog.freeSnapshot(alloc, snap);
            }
        };
        // Walks every allocation index of snapshot, including the ip dupe
        // that lands after the id copy: regression, a failure there used to
        // leak the id copy because the errdefer only saw appended items.
        try std.testing.checkAllAllocationFailures(gpa, Runner.run, .{&cat});
    }

    pub fn updateGoodput(self: *Catalog, ip: []const u8, port: u16, bps: f64) void {
        // rangeBps returns 0 for a non-positive elapsed time (same-ns
        // clock sample on a tiny piece). Applying that as a real 0 B/s
        // sample pulls the EWMA 30% toward zero and after a handful of
        // sub-resolution fetches the path looks dead. Inf/NaN would
        // poison pickBest the same way. Skip; keep the prior.
        if (!std.math.isFinite(bps) or bps <= 0) return;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const p = self.pathByAddr(ip, port) orelse return;
        // Finite-and->1 rather than `ewma <= 1`: a NaN prior makes `<=`
        // false, and a +inf prior passes `> 1`, so either blend keeps the
        // poison forever (pathScore floors it to 1 B/s for the process's
        // life). Same gate pathScore applies to its input.
        if (!(std.math.isFinite(p.ewma_bps) and p.ewma_bps > 1)) {
            p.ewma_bps = bps;
        } else {
            p.ewma_bps = 0.3 * bps + 0.7 * p.ewma_bps;
        }
    }

    test "updateGoodput ignores non-positive and non-finite samples" {
        const gpa = std.testing.allocator;
        var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
        defer cat.deinit();
        try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.1", .port = 1, .ewma_bps = 1e8, .hops = 0 });

        const prior = cat.paths.items[0].ewma_bps;
        cat.updateGoodput("10.0.0.1", 1, 0);
        cat.updateGoodput("10.0.0.1", 1, -1);
        cat.updateGoodput("10.0.0.1", 1, std.math.inf(f64));
        cat.updateGoodput("10.0.0.1", 1, std.math.nan(f64));
        try std.testing.expectEqual(prior, cat.paths.items[0].ewma_bps);

        cat.updateGoodput("10.0.0.1", 1, 5e9);
        // 0.3*5e9 + 0.7*1e8, written out: restating the blend here would
        // pass a formula that moved the weights and the assertion together.
        try std.testing.expectEqual(@as(f64, 1_570_000_000.0), cat.paths.items[0].ewma_bps);
    }

    test "updateGoodput resets a non-finite prior instead of blending it forever" {
        const gpa = std.testing.allocator;
        var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
        defer cat.deinit();
        try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.1", .port = 1, .ewma_bps = std.math.nan(f64), .hops = 0 });

        // NaN <= 1 is false, so the blend branch would keep NaN forever and
        // pathScore would floor this path to 1 B/s for the process's life.
        cat.updateGoodput("10.0.0.1", 1, 5e9);
        try std.testing.expectEqual(@as(f64, 5e9), cat.paths.items[0].ewma_bps);

        cat.paths.items[0].ewma_bps = std.math.inf(f64);
        cat.finishFetch("10.0.0.1", 1, 5e9);
        try std.testing.expectEqual(@as(f64, 5e9), cat.paths.items[0].ewma_bps);
    }

    test "inflight handles the i32 minimum delta without negating it" {
        const gpa = std.testing.allocator;
        var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
        defer cat.deinit();
        try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.1", .port = 1, .ewma_bps = 1e8, .hops = 0 });

        try std.testing.expectEqual(@as(u32, 2), cat.inflight("10.0.0.1", 1, 2));
        // -minInt(i32) overflows i32; saturating subtraction floors at 0.
        try std.testing.expectEqual(@as(u32, 0), cat.inflight("10.0.0.1", 1, std.math.minInt(i32)));
        try std.testing.expectEqual(@as(u32, 0), cat.paths.items[0].inflight.load(.monotonic));
    }

    /// Completes one successful peer piece fetch in a single `mu` window:
    /// decrements `inflight` by 1 and blends a finite positive `bps` sample
    /// into `ewma_bps` (combining `inflight(-1)` + `updateGoodput` into one
    /// lock acquisition and linear path scan).
    pub fn finishFetch(self: *Catalog, ip: []const u8, port: u16, bps: f64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const p = self.pathByAddr(ip, port) orelse return;
        const old = p.inflight.load(.monotonic);
        p.inflight.store(old -| 1, .monotonic);
        if (std.math.isFinite(bps) and bps > 0) {
            // Same finite-prior rule as updateGoodput: a NaN or +inf prior
            // would blend forever instead of resetting to the sample.
            if (!(std.math.isFinite(p.ewma_bps) and p.ewma_bps > 1)) {
                p.ewma_bps = bps;
            } else {
                p.ewma_bps = 0.3 * bps + 0.7 * p.ewma_bps;
            }
        }
    }

    pub fn inflight(self: *Catalog, ip: []const u8, port: u16, delta: i32) u32 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const p = self.pathByAddr(ip, port) orelse return 0;
        if (delta > 0) {
            return p.inflight.fetchAdd(@intCast(delta), .monotonic) + @as(u32, @intCast(delta));
        }
        const old = p.inflight.load(.monotonic);
        // Widen before negating: -minInt(i32) overflows i32 (panic in safe
        // builds, wrap in ReleaseFast). delta <= 0 here, so the magnitude
        // is -@as(i64, delta), which always fits u32.
        const sub: u32 = @intCast(-@as(i64, delta));
        const nv = if (old > sub) old - sub else 0;
        p.inflight.store(nv, .monotonic);
        return nv;
    }

    /// Path keyed to (ip, port), or null. Caller must hold mu; every
    /// address-keyed lookup on the live list goes through here so the
    /// keying contract cannot drift between callers.
    fn pathByAddr(self: *Catalog, ip: []const u8, port: u16) ?*Path {
        for (self.paths.items) |*p| {
            if (p.port == port and std.mem.eql(u8, p.ip, ip)) return p;
        }
        return null;
    }
};

pub fn localIpv4(gpa: std.mem.Allocator) ![][]const u8 {
    var ifa: ?*c.struct_ifaddrs = null;
    if (c.getifaddrs(&ifa) != 0) return error.Ifaddrs;
    defer c.freeifaddrs(ifa);
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |s| gpa.free(s);
        list.deinit(gpa);
    }
    var p = ifa;
    while (p) |node| {
        defer p = node.ifa_next;
        const addr = node.ifa_addr orelse continue;
        if (addr.*.sa_family != c.AF_INET) continue;
        const flags = node.ifa_flags;
        if ((flags & @as(@TypeOf(flags), @intCast(c.IFF_LOOPBACK))) != 0) continue;
        if ((flags & @as(@TypeOf(flags), @intCast(c.IFF_UP))) == 0) continue;
        const sin: *c.struct_sockaddr_in = @ptrCast(@alignCast(addr));
        var buf: [c.INET_ADDRSTRLEN]u8 = undefined;
        const span = sys.dottedQuad(&buf, sin.sin_addr.s_addr) orelse continue;
        if (!shouldAdvertise(span)) continue;
        var dup = false;
        for (list.items) |have| {
            if (std.mem.eql(u8, have, span)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        try list.ensureUnusedCapacity(gpa, 1);
        list.appendAssumeCapacity(try gpa.dupe(u8, span));
    }
    // getifaddrs enumeration order varies across reboots and machines;
    // hopsBetween takes the min so order is already irrelevant there, but
    // leaseAddrs publishes this list into the lease JSON, so sort by dotted
    // quad so the document is a function of the NIC set alone.
    std.mem.sort([]const u8, list.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    return list.toOwnedSlice(gpa);
}

fn shouldAdvertise(ip: []const u8) bool {
    var oct: [4]u8 = undefined;
    if (!sys.parseV4(ip, &oct)) return false;
    if (!sys.isDialableHost(&oct)) return false;
    if (oct[0] == 127) return false;
    if (oct[0] == 169 and oct[1] == 254) return false;
    return true;
}

fn shortName(s: []const u8) []const u8 {
    if (std.mem.findScalar(u8, s, '.')) |i| {
        if (i > 0) return s[0..i];
    }
    return s;
}

/// Scratch size for one gethostname read: enough for the longest name
/// either libc's HOST_NAME_MAX allows (glibc 64, musl 255, both plus NUL) or
/// the longest id validId accepts, whichever is larger. A buffer sized by
/// the build libc alone read a 65..246-byte kernel hostname fully on musl
/// hosts and truncated it silently on glibc hosts, where two nodes sharing
/// a 64-byte prefix would publish under one lease id.
const hostname_buf_bytes: usize = @max(c.HOST_NAME_MAX + 1, max_id_bytes + 1);

/// The usable cluster id for a raw kernel hostname, copied into buf, or
/// null when the short name is empty, does not fit buf, or fails validId:
/// the same gate --id answers to, since a hostname is kernel-set operator
/// input and one with a quote or slash would publish a lease document or
/// file name every peer's parser refuses.
fn copyHostnameId(raw: []const u8, buf: []u8) ?[]const u8 {
    const s = shortName(raw);
    if (s.len == 0 or s.len >= buf.len or !validId(s)) return null;
    @memcpy(buf[0..s.len], s);
    return buf[0..s.len];
}

/// Cluster id for this node, written into buf ("node" when unnamed). The
/// returned slice aliases buf (or static text), never gethostname's own
/// storage.
pub fn hostname(buf: []u8) []const u8 {
    var host_buf: [hostname_buf_bytes]u8 = undefined;
    if (c.gethostname(&host_buf, host_buf.len) != 0) {
        // A shared fallback id makes every such node publish the same lease
        // file and overwrite each other; operators must see why.
        std.log.warn("hostname unavailable; using cluster id \"node\"", .{});
        return "node";
    }
    // gethostname may truncate without a NUL when the name exceeds the
    // buffer; a truncated read must fall back loudly below, never publish
    // a prefix another node's longer name could collide with.
    const raw = std.mem.sliceTo(&host_buf, 0);
    if (raw.len == host_buf.len) {
        std.log.warn("hostname exceeds {d} bytes; using cluster id \"node\"", .{host_buf.len});
        return "node";
    }
    if (copyHostnameId(raw, buf)) |name| return name;
    // Same echo policy as refresh/sweepLeases: a name failing the
    // printable gate must not forge log lines or inject terminal escapes.
    std.log.warn("hostname \"{s}\" unusable as cluster id; using \"node\"", .{proto.displayName(shortName(raw))});
    return "node";
}

test "have cache stores, replaces, evicts at cap, and frees" {
    const gpa = std.testing.allocator;
    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &addrs, &.{}, &.{});
    defer cat.deinit();

    // One edge read of the real clock; every decision below runs on this
    // instant or offsets of it, so the TTL behavior is replayable exactly.
    const t0 = sys.monoMs(std.testing.io);

    try std.testing.expect(cat.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0) == null);

    cat.havePut("a.bin", "10.0.0.1", 18080, &.{ 1, 2 }, 4096, t0);
    {
        const got = cat.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0).?;
        defer gpa.free(got.bits);
        try std.testing.expectEqualSlices(u8, &.{ 1, 2 }, got.bits);
        // The alignment context rides with the bits: a TTL hit must answer
        // exactly what a fresh probe would have.
        try std.testing.expectEqual(@as(u32, 4096), got.piece_size);
        try std.testing.expect(got.hasPiece(0, 4096));
        try std.testing.expect(!got.hasPiece(1, 4096));
        try std.testing.expect(got.hasPiece(9, 4096));
        try std.testing.expect(!got.hasPiece(0, 8192));
    }
    // haveHas reads the same line without copying the bitmap.
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("a.bin", "10.0.0.1", 18080, 0, 4096, t0));
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("a.bin", "10.0.0.1", 18080, 1, 4096, t0));
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("a.bin", "10.0.0.1", 18080, 9, 4096, t0));
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("a.bin", "10.0.0.1", 18080, 0, 8192, t0));
    try std.testing.expect(cat.haveHas("b.bin", "10.0.0.1", 18080, 0, 4096, t0) == null);
    // A different rel, ip, or port must not hit this entry.
    try std.testing.expect(cat.haveGet(gpa, "b.bin", "10.0.0.1", 18080, t0) == null);
    try std.testing.expect(cat.haveGet(gpa, "a.bin", "10.0.0.2", 18080, t0) == null);

    // Same key replaces in place instead of growing the table.
    cat.havePut("a.bin", "10.0.0.1", 18080, &.{3}, 8192, t0);
    {
        const got = cat.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0).?;
        defer gpa.free(got.bits);
        try std.testing.expectEqualSlices(u8, &.{3}, got.bits);
        try std.testing.expectEqual(@as(u32, 8192), got.piece_size);
    }
    try std.testing.expectEqual(@as(usize, 1), cat.have_cache.items.len);

    // Past the TTL the same entry answers nothing: stale bits would send
    // fills to pieces a peer no longer has. Virtual time pins the exact
    // boundary without sleeping: still fresh one tick before expiry, gone
    // the moment the window closes (haveGet is exclusive of expires_ms).
    if (cat.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0 + Catalog.have_ttl_ms - 1)) |fresh| {
        gpa.free(fresh.bits);
    } else return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("a.bin", "10.0.0.1", 18080, 0, 8192, t0 + Catalog.have_ttl_ms - 1));
    try std.testing.expect(cat.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0 + Catalog.have_ttl_ms) == null);
    try std.testing.expect(cat.haveHas("a.bin", "10.0.0.1", 18080, 0, 8192, t0 + Catalog.have_ttl_ms) == null);

    // Distinct keys fill to the cap; one more insert evicts exactly one
    // entry so the bound holds. Expiries are staggered (earlier inserts
    // expire sooner), so the documented victim choice -- expired first,
    // else soonest to expire -- names a specific casualty per spill, and
    // the freshest line (a.bin) must survive both.
    var i: usize = 0;
    while (i < Catalog.have_cache_cap) : (i += 1) {
        var name_buf: [32]u8 = undefined;
        const name = try std.mem.print(&name_buf, "f{d}.bin", .{i});
        const put_at = t0 - @as(i64, @intCast(Catalog.have_cache_cap - i));
        cat.havePut(name, "10.1.0.1", 18080, &.{@intCast(i)}, 0, put_at);
    }
    try std.testing.expectEqual(@as(usize, Catalog.have_cache_cap), cat.have_cache.items.len);
    // f31's insert evicted soonest-to-expire f0, not the newest entry.
    try std.testing.expect(cat.haveGet(gpa, "f0.bin", "10.1.0.1", 18080, t0) == null);
    if (cat.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0)) |fresh| {
        gpa.free(fresh.bits);
    } else return error.TestUnexpectedResult;
    cat.havePut("spill.bin", "10.1.0.1", 18080, &.{0}, 0, t0);
    try std.testing.expectEqual(@as(usize, Catalog.have_cache_cap), cat.have_cache.items.len);
    // The next spill drains the next-soonest expiry in sequence.
    try std.testing.expect(cat.haveGet(gpa, "f1.bin", "10.1.0.1", 18080, t0) == null);
    if (cat.haveGet(gpa, "f31.bin", "10.1.0.1", 18080, t0)) |fresh| {
        gpa.free(fresh.bits);
    } else return error.TestUnexpectedResult;
}

test "have cache evicts equal-TTL ties by key, never by insert order" {
    const gpa = std.testing.allocator;
    // Virtual instant: every line in a fill shares one now_ms (ProbeCtx),
    // so equal expires_ms is the overflow case a concurrent probe hits.
    const t0: i64 = 1_000_000;

    const Fill = struct {
        fn toCap(cat: *Catalog, first: []const []const u8) void {
            for (first) |name| cat.havePut(name, "10.0.0.1", 18080, &.{1}, 0, t0);
            var i: usize = first.len;
            while (i < Catalog.have_cache_cap) : (i += 1) {
                var name_buf: [32]u8 = undefined;
                const name = std.mem.print(&name_buf, "n{d:0>2}.bin", .{i}) catch unreachable;
                cat.havePut(name, "10.0.0.1", 18080, &.{1}, 0, t0);
            }
            cat.havePut("spill.bin", "10.0.0.1", 18080, &.{1}, 0, t0);
        }
    };

    // Smallest key last: array-order eviction would drop c.bin (slot 0).
    var cat_scrambled = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat_scrambled.deinit();
    Fill.toCap(&cat_scrambled, &.{ "c.bin", "b.bin", "a.bin" });
    try std.testing.expectEqual(@as(usize, Catalog.have_cache_cap), cat_scrambled.have_cache.items.len);
    try std.testing.expect(cat_scrambled.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0) == null);
    if (cat_scrambled.haveGet(gpa, "c.bin", "10.0.0.1", 18080, t0)) |fresh| {
        gpa.free(fresh.bits);
    } else return error.TestUnexpectedResult;
    if (cat_scrambled.haveGet(gpa, "spill.bin", "10.0.0.1", 18080, t0)) |fresh| {
        gpa.free(fresh.bits);
    } else return error.TestUnexpectedResult;

    // Smallest key first: the same casualty, so insert order cannot matter.
    var cat_sorted = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat_sorted.deinit();
    Fill.toCap(&cat_sorted, &.{ "a.bin", "b.bin", "c.bin" });
    try std.testing.expect(cat_sorted.haveGet(gpa, "a.bin", "10.0.0.1", 18080, t0) == null);
    if (cat_sorted.haveGet(gpa, "c.bin", "10.0.0.1", 18080, t0)) |fresh| {
        gpa.free(fresh.bits);
    } else return error.TestUnexpectedResult;
}

test "collectCachedCands answers from the have cache and skips incomplete clusters" {
    const gpa = std.testing.allocator;
    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    const t0 = sys.monoMs(std.testing.io);

    try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.1", .port = 1, .ewma_bps = 1e8, .hops = 0 });
    try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.2", .port = 1, .ewma_bps = 1e8, .hops = 1 });
    try cat.paths.append(gpa, .{ .peer_id = "b", .ip = "10.1.0.1", .port = 1, .ewma_bps = 1e8, .hops = 0 });

    var cand_buf: [Catalog.cached_cand_cap]PathCand = undefined;
    var ip_buf: [Catalog.cached_cand_cap][Catalog.ip4_text_max]u8 = undefined;

    // No cache lines yet: the caller must probe.
    try std.testing.expect(cat.collectCachedCands("m.bin", 0, 4096, t0, &cand_buf, &ip_buf) == null);

    // One peer answered; the other is still unknown.
    cat.havePut("m.bin", "10.0.0.1", 1, &.{0b0000_0001}, 4096, t0);
    try std.testing.expect(cat.collectCachedCands("m.bin", 0, 4096, t0, &cand_buf, &ip_buf) == null);

    // A healthy 404 is an empty bitmap: both peers have now answered, and
    // the miss peer's addresses all inherit that group's !have bit.
    cat.havePut("m.bin", "10.1.0.1", 1, &.{}, 0, t0);
    const cands = cat.collectCachedCands("m.bin", 0, 4096, t0, &cand_buf, &ip_buf).?;
    try std.testing.expectEqual(@as(usize, 3), cands.len);
    try std.testing.expect(cands[0].have);
    try std.testing.expect(cands[1].have);
    try std.testing.expect(!cands[2].have);
    try std.testing.expectEqualStrings("10.0.0.1", cands[0].ip);
    try std.testing.expectEqualStrings("10.0.0.2", cands[1].ip);
    try std.testing.expectEqualStrings("10.1.0.1", cands[2].ip);

    // Empty bits still occupy a cache line: haveHas is false, not null.
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("m.bin", "10.1.0.1", 1, 0, 4096, t0));
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("m.bin", "10.0.0.1", 1, 0, 4096, t0));
}

test "probeTryClaim singleflights one rel and isolates another" {
    const gpa = std.testing.allocator;
    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &addrs, &.{}, &.{});
    defer cat.deinit();

    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("a.bin"));
    try std.testing.expectEqual(Catalog.ProbeClaim.busy, cat.probeTryClaim("a.bin"));
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("b.bin"));
    try std.testing.expectEqual(Catalog.ProbeClaim.busy, cat.probeTryClaim("b.bin"));
    cat.probeRelease("a.bin");
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("a.bin"));
    try std.testing.expectEqual(Catalog.ProbeClaim.busy, cat.probeTryClaim("b.bin"));
    cat.probeRelease("a.bin");
    cat.probeRelease("b.bin");
    cat.probeRelease("a.bin");
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("a.bin"));
    cat.probeRelease("a.bin");
}

test "probeTryClaim cap overflow still lets the caller probe" {
    const gpa = std.testing.allocator;
    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &addrs, &.{}, &.{});
    defer cat.deinit();

    var i: usize = 0;
    while (i < Catalog.probe_inflight_cap) : (i += 1) {
        var name_buf: [16]u8 = undefined;
        const name = std.mem.print(&name_buf, "f{d}.bin", .{i}) catch unreachable;
        try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim(name));
    }
    try std.testing.expectEqual(Catalog.ProbeClaim.overflow, cat.probeTryClaim("spill.bin"));
    try std.testing.expectEqual(Catalog.ProbeClaim.overflow, cat.probeTryClaim("spill.bin"));
    // A third refusal of the same name must stay .overflow: a gate that
    // answered .busy for a name it never stored would pass the two lines
    // above and then skip the release below, so the slot leak never shows.
    try std.testing.expectEqual(Catalog.ProbeClaim.overflow, cat.probeTryClaim("spill.bin"));
    cat.probeRelease("f0.bin");
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("spill.bin"));
    try std.testing.expectEqual(Catalog.ProbeClaim.busy, cat.probeTryClaim("spill.bin"));
    cat.probeRelease("spill.bin");
    i = 0;
    while (i < Catalog.probe_inflight_cap) : (i += 1) {
        var name_buf: [16]u8 = undefined;
        const name = std.mem.print(&name_buf, "f{d}.bin", .{i}) catch unreachable;
        cat.probeRelease(name);
    }
}

test "proto.containsControl gates lease names and ids for log echo" {
    try std.testing.expect(!proto.containsControl("spark1.json"));
    try std.testing.expect(!proto.containsControl("spark9"));
    // CR/LF would forge multi-line daemon log entries
    try std.testing.expect(proto.containsControl("a\n2026-08-24 ERROR forged"));
    try std.testing.expect(proto.containsControl("a\rb"));
    // ESC and other C0 bytes, plus DEL, would inject terminal escapes
    try std.testing.expect(proto.containsControl("\x1b]0;pwned\x07"));
    try std.testing.expect(proto.containsControl("\x7f"));
    // C1 controls ride in as UTF-8 (0xC2 0x80..0xC2 0x9F), past a C0-only
    // byte gate: an id "\u{9d}0;pwned\u{9c}" is an 8-bit OSC sequence some
    // terminal families honor even in UTF-8 mode, and "\u{9b}31m" is CSI.
    try std.testing.expect(proto.containsControl("a\xc2\x9bd"));
    try std.testing.expect(proto.containsControl("\xc2\x9d0;pwned\xc2\x9c"));
    try std.testing.expect(proto.containsControl("\xc2\x9b"));
    // Unicode line/paragraph separators split log lines in Unicode-aware
    // terminals the same way CR/LF does; a C0/C1-only gate still echoes
    // "spark1\u{2028}ERROR forged" as two lines.
    try std.testing.expect(proto.containsControl("spark1\u{2028}ERROR forged"));
    try std.testing.expect(proto.containsControl("spark1\u{2029}p"));
    try std.testing.expect(proto.containsControl("spark1\u{202e}gnp"));
    try std.testing.expect(proto.containsControl("spark1\u{200f}"));
    try std.testing.expect(proto.containsControl("spark1\u{2066}x"));
    try std.testing.expect(proto.containsControl("spark1\u{061c}"));
    try std.testing.expect(proto.containsControl("spark1\u{200b}"));
    try std.testing.expect(proto.containsControl("spark1\u{2060}"));
    try std.testing.expect(proto.containsControl("spark1\u{fe0f}"));
    try std.testing.expect(proto.containsControl("\u{feff}spark1"));
    try std.testing.expect(proto.containsControl("spark1\u{ad}"));
    try std.testing.expect(proto.containsControl("spark1\u{180f}"));
    try std.testing.expect(proto.containsControl("spark1\u{1bca0}"));
    try std.testing.expect(proto.containsControl("spark1\u{e0100}"));
    try std.testing.expect(proto.containsControl("spark1\u{e007f}"));
    // Display text above the C1 range stays echoable: NBSP (U+00A0) shares
    // the 0xC2 lead byte but is not a control, nor are accented names.
    try std.testing.expect(!proto.containsControl("caf\xc3\xa9"));
    try std.testing.expect(!proto.containsControl("\xc2\xa0"));
    // A trailing 0xC2 with no continuation byte is invalid UTF-8 display
    // noise, not an injectable control. Incomplete U+2028 encodings match.
    try std.testing.expect(!proto.containsControl("a\xc2"));
    try std.testing.expect(!proto.containsControl("a\xe2\x80"));
    try std.testing.expect(!proto.containsControl("a\xe2"));
    try std.testing.expect(!proto.containsControl("a\xef"));
    try std.testing.expect(!proto.containsControl("a\xef\xb8"));
    try std.testing.expect(!proto.containsControl("a\xf3"));
    try std.testing.expect(!proto.containsControl("a\xf3\xa0\x84"));
    try std.testing.expect(!proto.containsControl("a\xf0\x9b\xb2"));
    try std.testing.expect(!proto.containsControl("a\u{ac}"));
    try std.testing.expect(!proto.containsControl("a\u{1810}"));
    try std.testing.expect(!proto.containsControl("a\u{1bc9f}"));
}

test "validId gates the lease file name and JSON document" {
    try std.testing.expect(validId("spark1"));
    try std.testing.expect(validId("spark_1"));
    try std.testing.expect(validId("node-9.a")); // dots after the first char are fine
    try std.testing.expect(validId("spark 1")); // spaces survive name/JSON/log paths
    try std.testing.expect(validId("x~!@#$%^&*()+=[]{};',<>?|`"));
    // empty: every empty-id node would share one lease file
    try std.testing.expect(!validId(""));
    // leading dot: refresh skips dot files, so the lease would be invisible
    try std.testing.expect(!validId(".hidden"));
    try std.testing.expect(!validId(".."));
    // path separator: the id names .cluster/<id>.json
    try std.testing.expect(!validId("a/b"));
    // quote or backslash: formatLease embeds the id verbatim as a JSON
    // string; either would publish a document every peer parses as corrupt
    try std.testing.expect(!validId("a\"b"));
    try std.testing.expect(!validId("a\\b"));
    // control bytes and non-ASCII: same JSON corruption via invalid escapes
    try std.testing.expect(!validId("a\nb"));
    try std.testing.expect(!validId("a\tb"));
    try std.testing.expect(!validId("h\xc3\xa9llo"));
}

test "validId reserves filename space for atomic lease staging" {
    try std.testing.expect(validId(&@as([246]u8, @splat('x'))));
    try std.testing.expect(!validId(&@as([247]u8, @splat('x'))));
    try std.testing.expect(!validId(&@as([255]u8, @splat('x'))));
    try std.testing.expect(!validId(&@as([4096]u8, @splat('x'))));
}

const seed_id_max = fuzzcorpus.entry(&@as([246]u8, @splat('x')));
const seed_id_overlong = fuzzcorpus.entry(&@as([247]u8, @splat('x')));
const seed_id_plain = fuzzcorpus.entry("spark1");
const seed_id_dotted = fuzzcorpus.entry("node-9.a");
const seed_id_punct = fuzzcorpus.entry("x~!@#$%^&*()+=[]{};',<>?|`");
const seed_id_empty = fuzzcorpus.entry("");
const seed_id_leading_dot = fuzzcorpus.entry(".hidden");
const seed_id_dotdot = fuzzcorpus.entry("..");
const seed_id_separator = fuzzcorpus.entry("a/b");
const seed_id_quote = fuzzcorpus.entry("a\"b");
const seed_id_backslash = fuzzcorpus.entry("a\\b");
const seed_id_newline = fuzzcorpus.entry("a\nb");
const seed_id_nul = fuzzcorpus.entry("a\x00b");
const seed_id_non_ascii = fuzzcorpus.entry("h\xc3\xa9llo");
const seed_id_space = fuzzcorpus.entry("spark 1");
const seed_id_line_sep = fuzzcorpus.entry("spark1\u{2028}ERROR forged");
const seed_id_zwsp = fuzzcorpus.entry("spark1\u{200b}");
const seed_id_vs = fuzzcorpus.entry("spark1\u{fe0f}");
const seed_id_shy = fuzzcorpus.entry("spark1\u{ad}");
const seed_id_vs17 = fuzzcorpus.entry("spark1\u{e0100}");

const fuzz_id_corpus = [_][]const u8{
    &seed_id_max,
    &seed_id_overlong,
    &seed_id_plain,
    &seed_id_dotted,
    &seed_id_punct,
    &seed_id_empty,
    &seed_id_leading_dot,
    &seed_id_dotdot,
    &seed_id_separator,
    &seed_id_quote,
    &seed_id_backslash,
    &seed_id_newline,
    &seed_id_nul,
    &seed_id_non_ascii,
    &seed_id_space,
    &seed_id_line_sep,
    &seed_id_zwsp,
    &seed_id_vs,
    &seed_id_shy,
    &seed_id_vs17,
};

/// Lease ids arrive as other nodes' JSON on shared NFS storage and fan out
/// into three sinks: the lease file name, the verbatim JSON string this node
/// republishes, and daemon log lines. The harness pins all three edges:
/// validId must equal an independent restatement of its published contract
/// (so a table or loop drift cannot self-confirm); accepted ids are always
/// printable, so proto.displayName echoes them verbatim; and every accepted id
/// survives the write/read pair publish() and refresh() perform -- embedded
/// by formatLease, parsed back by parseLease byte-exact. Rejected ids
/// legitimately skip that last leg (the writer never publishes them).
fn fuzzIdGateOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const id = buf[0..smith.slice(&buf)];
    const ok = validId(id);

    var ref = id.len > 0 and id.len <= 246 and id[0] != '.';
    for (id) |ch| {
        if (ch < 0x20 or ch > 0x7e or ch == '/' or ch == '"' or ch == '\\') ref = false;
    }
    try std.testing.expectEqual(ref, ok);

    try std.testing.expectEqual(!proto.containsControl(id), std.mem.eql(u8, id, proto.displayName(id)));
    if (!ok) return;

    var doc_buf: [512]u8 = undefined;
    const addrs = [_]proto.LeaseAddr{.{ .ip = "192.168.0.11", .port = proto.default_port }};
    const doc = try proto.formatLease(&doc_buf, id, 1710000060, &addrs);
    const parsed = try proto.parseLease(std.testing.allocator, doc);
    defer parsed.deinit();
    try std.testing.expectEqualStrings(id, parsed.value.id);
}

test "fuzz cluster id gate keeps ids name-safe log-safe and json round-trippable" {
    try std.testing.fuzz({}, fuzzIdGateOne, .{ .corpus = &fuzz_id_corpus });
}

const sweep_lease_json = "{\"id\":\"x\",\"until\":1,\"addrs\":[]}";

/// Writes `body` to `{cluster_d}/{name}`. Returns the path in `path_buf`.
fn sweepWriteLease(
    zbuf: *[192]u8,
    path_buf: *[192]u8,
    cluster_d: []const u8,
    name: []const u8,
    body: []const u8,
) ![]const u8 {
    const fp = try std.mem.print(path_buf, "{s}/{s}", .{ cluster_d, name });
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(zbuf, fp), body));
    return fp;
}

fn sweepExists(zbuf: *[192]u8, fp: []const u8) bool {
    var stbuf: c.struct_stat = undefined;
    const z = sys.toZ(zbuf, fp) catch return false;
    return sys.statPath(z, &stbuf) == 0;
}

test "sweepLeases removes stale claims, keeps fresh and own" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-sweep");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var old_buf: [192]u8 = undefined;
    const old_fp = try sweepWriteLease(&zbuf, &old_buf, cluster_d, "dead.json", sweep_lease_json);
    var new_buf: [192]u8 = undefined;
    const new_fp = try sweepWriteLease(&zbuf, &new_buf, cluster_d, "alive.json", sweep_lease_json);
    var tmpf_buf: [192]u8 = undefined;
    const tmp_fp = try sweepWriteLease(&zbuf, &tmpf_buf, cluster_d, "crashed.json.tmp", "half");
    // Own lease kept (self-id skip), left at write mtime as the clock sample.
    var me_buf: [192]u8 = undefined;
    const me_fp = try sweepWriteLease(&zbuf, &me_buf, cluster_d, "me.json", sweep_lease_json);

    // Age dead.json and crashed.json.tmp beyond the sweep cutoff. me.json
    // stays at its write mtime: production publishes then sweeps, so the
    // own-lease stamp is the origin-filesystem clock the cutoff uses. One
    // edge instant drives the mtime stamps and the sweep call, so every
    // aged file sits exactly sweep_min_age_secs outside that clock no
    // matter how long the test takes between those steps.
    const sweep_now = sys.nowSec(std.testing.io);
    const past_sec = sweep_now - 2 * Catalog.sweep_min_age_secs;
    for ([_][]const u8{ old_fp, tmp_fp }) |fp| {
        try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, fp, past_sec));
    }

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    for (0..2) |pass| {
        if (pass == 1) {
            // Own lease with stale mtime: still kept (publish failures must stay
            // visible). Cutoff then follows that stale stamp, so a second pass
            // must not start deleting survivors.
            try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, me_fp, past_sec));
        }
        cat.sweepLeases();
        try std.testing.expect(!sweepExists(&zbuf, old_fp));
        try std.testing.expect(!sweepExists(&zbuf, tmp_fp));
        try std.testing.expect(sweepExists(&zbuf, new_fp));
        try std.testing.expect(sweepExists(&zbuf, me_fp));
    }
}

test "sweepLeases unlinks stale names as a set, not readdir arrival order" {
    // zzz written first so creation-order readdir would visit it before aaa.
    // Both must go; the survivor set is the name set, not directory cookies.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-sweep-order");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var zzz_buf: [192]u8 = undefined;
    const zzz_fp = try sweepWriteLease(&zbuf, &zzz_buf, cluster_d, "zzz.json", sweep_lease_json);
    var mmm_buf: [192]u8 = undefined;
    const mmm_fp = try sweepWriteLease(&zbuf, &mmm_buf, cluster_d, "mmm.json", sweep_lease_json);
    var aaa_buf: [192]u8 = undefined;
    const aaa_fp = try sweepWriteLease(&zbuf, &aaa_buf, cluster_d, "aaa.json", sweep_lease_json);
    var me_buf: [192]u8 = undefined;
    const me_fp = try sweepWriteLease(&zbuf, &me_buf, cluster_d, "me.json", sweep_lease_json);

    const sweep_now = sys.nowSec(std.testing.io);
    const past_sec = sweep_now - 2 * Catalog.sweep_min_age_secs;
    for ([_][]const u8{ zzz_fp, mmm_fp, aaa_fp }) |fp| {
        try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, fp, past_sec));
    }

    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    cat.sweepLeases();

    try std.testing.expect(!sweepExists(&zbuf, zzz_fp));
    try std.testing.expect(!sweepExists(&zbuf, mmm_fp));
    try std.testing.expect(!sweepExists(&zbuf, aaa_fp));
    try std.testing.expect(sweepExists(&zbuf, me_fp));
}

test "sweepLeases ages origin mtimes against our own lease, not CLOCK_REALTIME" {
    // NAS five-plus minutes behind the spark: every live mtime looks older
    // than sweep_min_age_secs on the node's wall clock. Comparing to
    // now_sec would unlink alive.json; comparing to me.json's mtime keeps
    // the live peer and still sweeps the one that actually went idle.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-sweep-skew");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var me_buf: [192]u8 = undefined;
    const me_fp = try sweepWriteLease(&zbuf, &me_buf, cluster_d, "me.json", sweep_lease_json);
    var new_buf: [192]u8 = undefined;
    const new_fp = try sweepWriteLease(&zbuf, &new_buf, cluster_d, "alive.json", sweep_lease_json);
    var old_buf: [192]u8 = undefined;
    const old_fp = try sweepWriteLease(&zbuf, &old_buf, cluster_d, "dead.json", sweep_lease_json);

    const sweep_now = sys.nowSec(std.testing.io);
    const nas_lag: i64 = Catalog.sweep_min_age_secs + 100;
    const own_ts = sweep_now - nas_lag;
    const live_ts = sweep_now - nas_lag + 10;
    const dead_ts = sweep_now - nas_lag - 2 * Catalog.sweep_min_age_secs;
    try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, me_fp, own_ts));
    try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, new_fp, live_ts));
    try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, old_fp, dead_ts));

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    cat.sweepLeases();

    try std.testing.expect(!sweepExists(&zbuf, old_fp));
    try std.testing.expect(sweepExists(&zbuf, new_fp));
    try std.testing.expect(sweepExists(&zbuf, me_fp));
}

test "sweepLeases compares the full mtime instant at the cutoff second" {
    // Own lease at (T, 0.9s) puts the cutoff at (T-300, 0.9s). A peer stamped
    // in that same second but after the cutoff instant is younger than
    // sweep_min_age_secs and must survive; one stamped before it in the
    // same second must go. A whole-second comparison swept both.
    const gpa = std.testing.allocator;
    var ob: [192]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-sweep-nsec");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [224]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var me_buf: [192]u8 = undefined;
    const me_fp = try sweepWriteLease(&zbuf, &me_buf, cluster_d, "me.json", sweep_lease_json);
    var late_buf: [192]u8 = undefined;
    const late_fp = try sweepWriteLease(&zbuf, &late_buf, cluster_d, "late.json", sweep_lease_json);
    var early_buf: [192]u8 = undefined;
    const early_fp = try sweepWriteLease(&zbuf, &early_buf, cluster_d, "early.json", sweep_lease_json);

    const own_sec: i64 = 1_700_000_300;
    const cutoff_sec = own_sec - Catalog.sweep_min_age_secs;
    try std.testing.expectEqual(@as(i32, 0), sys.touchPathNs(std.testing.io, me_fp, own_sec, 900_000_000));
    try std.testing.expectEqual(@as(i32, 0), sys.touchPathNs(std.testing.io, late_fp, cutoff_sec, 950_000_000));
    try std.testing.expectEqual(@as(i32, 0), sys.touchPathNs(std.testing.io, early_fp, cutoff_sec, 800_000_000));

    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    cat.sweepLeases();

    try std.testing.expect(sweepExists(&zbuf, late_fp));
    try std.testing.expect(!sweepExists(&zbuf, early_fp));
    try std.testing.expect(sweepExists(&zbuf, me_fp));
}

test "sweepLeases skips cleanup without an origin clock reference" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-sweep-no-clock");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    const nas_now: i64 = 1_700_000_000;
    const names = [_][]const u8{ "alive.json", "dead.json", "crashed.json.tmp" };
    var path_buf: [192]u8 = undefined;
    var zbuf: [192]u8 = undefined;
    for (names, 0..) |name, i| {
        const path = try std.mem.print(&path_buf, "{s}/{s}", .{ cluster_d, name });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, path), "{}"));
        const stamp = if (i == 0) nas_now else nas_now - 2 * Catalog.sweep_min_age_secs;
        try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, path, stamp));
    }

    cat.sweepLeases();
    var st: c.struct_stat = undefined;
    for (names) |name| {
        const path = try std.mem.print(&path_buf, "{s}/{s}", .{ cluster_d, name });
        try std.testing.expectEqual(@as(i32, 0), sys.statPath(try sys.toZ(&zbuf, path), &st));
    }

    cat.publish(nas_now);
    const own_path = try std.mem.print(&path_buf, "{s}/me.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, own_path, nas_now));
    cat.sweepLeases();
    for (names, 0..) |name, i| {
        const path = try std.mem.print(&path_buf, "{s}/{s}", .{ cluster_d, name });
        const rc = sys.statPath(try sys.toZ(&zbuf, path), &st);
        if (i == 0) try std.testing.expectEqual(@as(i32, 0), rc) else try std.testing.expect(rc != 0);
    }
}

test "hostname copies into buf" {
    var buf: [256]u8 = undefined;
    @memset(&buf, 0xaa);
    const name = hostname(&buf);
    try std.testing.expect(name.len > 0);
    try std.testing.expect(std.mem.findScalar(u8, name, '.') == null);
    if (name.ptr == buf[0..].ptr) {
        // Copied into the caller buffer: the returned slice is that prefix,
        // not a view of gethostname's stack storage.
        try std.testing.expect(name.len < buf.len);
        try std.testing.expectEqualSlices(u8, name, buf[0..name.len]);
    } else {
        // Documented fallback when gethostname fails or the short name is
        // unusable as a cluster id. A static string, never an alias of buf.
        try std.testing.expectEqualStrings("node", name);
    }
}

test "copyHostnameId accepts a name past glibc HOST_NAME_MAX" {
    // 100 bytes: past glibc's 64-byte HOST_NAME_MAX, inside musl's 255 and
    // validId's 246. A buffer sized by the build libc alone truncated this
    // silently on glibc hosts; the shared scratch now carries it whole.
    var buf: [512]u8 = undefined;
    const long_name = @as([100]u8, @splat('x'));
    const copied = copyHostnameId(&long_name, &buf).?;
    try std.testing.expectEqual(@as(usize, 100), copied.len);
    try std.testing.expectEqualSlices(u8, &long_name, copied);
    // Domain suffix still strips before the gate, and buffers one byte
    // short of the name still refuse rather than truncate.
    try std.testing.expectEqualStrings("spark1", copyHostnameId("spark1.lan", &buf).?);
    try std.testing.expect(copyHostnameId(&long_name, buf[0..50]) == null);
    try std.testing.expect(copyHostnameId(".hidden", &buf) == null);
    try std.testing.expect(hostname_buf_bytes > c.HOST_NAME_MAX);
    try std.testing.expect(hostname_buf_bytes >= max_id_bytes + 1);
}

test "shouldAdvertise skips loopback and link-local" {
    try std.testing.expect(shouldAdvertise("10.0.1.1"));
    try std.testing.expect(shouldAdvertise("192.168.0.211"));
    try std.testing.expect(!shouldAdvertise("127.0.0.1"));
    try std.testing.expect(!shouldAdvertise("127.0.0.2"));
    try std.testing.expect(!shouldAdvertise("169.254.1.1"));
    try std.testing.expect(!shouldAdvertise("169.254.0.1"));
    try std.testing.expect(!shouldAdvertise("0.0.0.0"));
    try std.testing.expect(!shouldAdvertise("255.255.255.255"));
    // parseV4 miss: a hostname or truncated quad must not be published.
    try std.testing.expect(!shouldAdvertise("spark1"));
    try std.testing.expect(!shouldAdvertise("10.0.1"));
    try std.testing.expect(!shouldAdvertise(""));
}

test "localIpv4 returns only advertiseable sorted deduped addresses" {
    // The advertised-address list feeds the cluster lease (leaseAddrs), so
    // whatever this host's NIC set looks like, the function's contract is
    // fixed: every entry must pass the same shouldAdvertise gate the lease
    // path trusts, sorted ascending with no duplicates. A loopback-only
    // host (CI container) legitimately gets an empty list.
    const gpa = std.testing.allocator;
    const ips = localIpv4(gpa) catch return error.SkipZigTest;
    defer {
        for (ips) |s| gpa.free(s);
        gpa.free(ips);
    }
    var prev: ?[]const u8 = null;
    for (ips) |ip| {
        try std.testing.expect(shouldAdvertise(ip));
        if (prev) |p| {
            // Ascending dotted-quad string order: the lease document must be
            // a function of the NIC set alone, never of getifaddrs
            // enumeration order (the dedup below keeps this strict).
            try std.testing.expect(std.mem.order(u8, p, ip) == .lt);
        }
        prev = ip;
    }
    // The same address can sit on several interfaces (bonding, aliases);
    // each may be published once.
    for (ips, 0..) |ip, i| {
        for (ips[i + 1 ..]) |later| {
            try std.testing.expect(!std.mem.eql(u8, ip, later));
        }
    }
}

test "localIpv4 releases addresses on allocation failure" {
    const Runner = struct {
        fn run(gpa: std.mem.Allocator) !void {
            const ips = localIpv4(gpa) catch |err| switch (err) {
                error.Ifaddrs => return error.SkipZigTest,
                else => return err,
            };
            defer {
                for (ips) |ip| gpa.free(ip);
                gpa.free(ips);
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{});
}

test "path score: 200G L2 beats 10G routed beats busy 200G" {
    // goodput / (1+hops) / (1+inflight), in bytes/s. Ordering alone would
    // still pass a formula that dropped the hop penalty (200G/8 stays above
    // 10G/8) or the inflight penalty (an unpenalized busy path ties fabric
    // and the strict > holds nowhere it should fail).
    const fabric = pathScore(200_000_000_000.0 / 8.0, 0, 0);
    const mgmt = pathScore(10_000_000_000.0 / 8.0, 1, 0);
    const busy = pathScore(200_000_000_000.0 / 8.0, 0, 8);
    try std.testing.expectEqual(@as(f64, 25_000_000_000.0), fabric);
    try std.testing.expectEqual(@as(f64, 625_000_000.0), mgmt);
    try std.testing.expectEqual(@as(f64, 25_000_000_000.0 / 9.0), busy);
}

test "path score floors non-finite goodputs instead of letting +inf win" {
    // +inf scored +inf before the isFinite guard and would win every
    // pickBest; NaN reached the floor only via the `> 1.0` comparison.
    // Both now read as the 1 B/s floor, hops/inflight penalties included.
    try std.testing.expectEqual(@as(f64, 1.0), pathScore(std.math.inf(f64), 0, 0));
    try std.testing.expectEqual(@as(f64, 1.0), pathScore(std.math.nan(f64), 0, 0));
    try std.testing.expectEqual(@as(f64, 1.0), pathScore(-std.math.inf(f64), 0, 0));
    try std.testing.expectEqual(@as(f64, 0.5), pathScore(std.math.inf(f64), 1, 0));
}

test "pickBest is exclusive: one winner, skips !have" {
    const cands = [_]PathCand{
        .{ .ip = "192.168.0.1", .port = 18080, .ewma_bps = 1e9, .hops = 0, .inflight = 0, .have = false },
        .{ .ip = "192.168.0.2", .port = 18080, .ewma_bps = 5e8, .hops = 0, .inflight = 0, .have = true },
        .{ .ip = "192.168.0.3", .port = 18080, .ewma_bps = 9e9, .hops = 0, .inflight = 0, .have = true },
    };
    const i = pickBest(&cands).?;
    try std.testing.expectEqual(@as(usize, 2), i);
    // Nobody holds the piece: null is the caller's signal to fall through to
    // the next tier, so both an empty candidate list and an all-!have one
    // must answer it.
    try std.testing.expect(pickBest(&.{}) == null);
    try std.testing.expect(pickBest(&.{cands[0]}) == null);
}

test "pickBest breaks score ties by ip and port, never by list order" {
    // A cold cluster hands every path the same prior, so equal scores are
    // the steady state; the winner must not follow lease-readdir order.
    const a = PathCand{ .ip = "10.0.0.2", .port = 18080, .ewma_bps = 1e9, .hops = 0, .inflight = 0, .have = true };
    const b = PathCand{ .ip = "10.0.0.1", .port = 18081, .ewma_bps = 1e9, .hops = 0, .inflight = 0, .have = true };
    try std.testing.expectEqual(@as(usize, 1), pickBest(&.{ a, b }).?);
    try std.testing.expectEqual(@as(usize, 0), pickBest(&.{ b, a }).?);
    // Same ip: the lower port wins regardless of arrival order.
    const lo = PathCand{ .ip = "10.0.0.2", .port = 18079, .ewma_bps = 1e9, .hops = 0, .inflight = 0, .have = true };
    try std.testing.expectEqual(@as(usize, 1), pickBest(&.{ a, lo }).?);
    try std.testing.expectEqual(@as(usize, 0), pickBest(&.{ lo, a }).?);
}

test "addrTieLess orders by ip then port" {
    // Same total order candTieLess gives candidates: the probe walk must
    // resolve equal priors by address bytes, never by lease arrival order.
    try std.testing.expect(addrTieLess("10.0.0.5", 18080, "10.0.0.9", 18080));
    try std.testing.expect(!addrTieLess("10.0.0.9", 18080, "10.0.0.5", 18080));
    try std.testing.expect(addrTieLess("10.0.0.5", 18079, "10.0.0.5", 18081));
    // Reflexivity: identical addresses compare false both ways.
    try std.testing.expect(!addrTieLess("10.0.0.5", 18080, "10.0.0.5", 18080));
}

test "same /24 is zero hops" {
    try std.testing.expectEqual(@as(u32, 0), hopsBetween("192.168.100.1", "192.168.100.2"));
    try std.testing.expectEqual(@as(u32, 0), hopsBetween("192.168.100.1", "192.168.100.1"));
    try std.testing.expectEqual(@as(u32, 1), hopsBetween("192.168.100.1", "192.168.0.11"));
    // Unparseable addresses are treated as routed, never as a same-subnet
    // shortcut that would make a garbage lease look like L2.
    try std.testing.expectEqual(@as(u32, 1), hopsBetween("not-an-ip", "192.168.100.1"));
    try std.testing.expectEqual(@as(u32, 1), hopsBetween("192.168.100.1", "256.0.0.1"));
}

test "shortName strips domain" {
    try std.testing.expectEqualStrings("spark1", shortName("spark1"));
    try std.testing.expectEqualStrings("spark2", shortName("spark2.local"));
    try std.testing.expectEqualStrings("spark1", shortName("spark1.lan.example"));
}

test "publish supports the longest valid cluster id" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-long-id");
    defer sys.deleteTree(std.testing.io, origin_d);
    const id = &@as([246]u8, @splat('x'));
    const addrs = [_]proto.LeaseAddr{.{ .ip = "127.0.0.1", .port = proto.default_port }};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, id, &addrs, &.{}, &.{});
    defer cat.deinit();
    cat.publish(100);
    try std.testing.expectEqual(@as(i32, 0), cat.publish_rc);
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const path = try std.mem.printSentinel(&pbuf, "{s}/.cluster/{s}.json", .{ origin_d, id }, 0);
    const blob = try sys.readFileAlloc(gpa, path, 4096);
    defer gpa.free(blob);
    const parsed = try proto.parseLease(gpa, blob);
    defer parsed.deinit();
    try std.testing.expectEqualStrings(id, parsed.value.id);
}

test "publish stages a parseable lease, leaves no tmp, and replaces in place" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-pub");
    defer sys.deleteTree(std.testing.io, origin_d);

    const addrs = [_]proto.LeaseAddr{
        .{ .ip = "192.168.100.10", .port = 18080, .mbps = 200000 },
        .{ .ip = "127.0.0.1", .port = 19090, .mbps = 0 },
    };
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    const pub_now = sys.nowSec(std.testing.io);
    cat.publish(pub_now);

    // The lease lands at <id>.json under .cluster with no .json.tmp staging
    // file left behind, and refresh's parser accepts exactly what publish
    // wrote: this roundtrip is what makes the node visible to peers.
    var zbuf: [192]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    var pbuf: [192]u8 = undefined;
    const lease_fp = try std.mem.print(&pbuf, "{s}/.cluster/me.json", .{origin_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zbuf, lease_fp), &stbuf) == 0);
    var tbuf: [192]u8 = undefined;
    const tmp_fp = try std.mem.print(&tbuf, "{s}/.cluster/me.json.tmp", .{origin_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zbuf, tmp_fp), &stbuf) != 0);

    const blob = try sys.readFileAlloc(gpa, try sys.toZ(&zbuf, lease_fp), 4096);
    defer gpa.free(blob);
    const parsed = try proto.parseLease(gpa, blob);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("me", parsed.value.id);
    // until is exactly the caller's instant plus the TTL: publish takes the
    // clock sample in, so the boundary is pinned with no drift allowance.
    try std.testing.expectEqual(pub_now + Catalog.lease_ttl_secs, parsed.value.until);
    try std.testing.expectEqual(@as(usize, 2), parsed.value.addrs.len);
    try std.testing.expectEqualStrings("192.168.100.10", parsed.value.addrs[0].ip);
    try std.testing.expectEqual(@as(u16, 18080), parsed.value.addrs[0].port);
    try std.testing.expectEqual(@as(u32, 200000), parsed.value.addrs[0].mbps);
    try std.testing.expectEqualStrings("127.0.0.1", parsed.value.addrs[1].ip);
    try std.testing.expectEqual(@as(u16, 19090), parsed.value.addrs[1].port);

    // A later tick republishes: rename over the live lease must replace the
    // document wholesale (new address set wins), never fail or append.
    const addrs2 = [_]proto.LeaseAddr{.{ .ip = "10.9.9.9", .port = 19100, .mbps = 10000 }};
    var cat2 = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs2, &.{}, &.{});
    defer cat2.deinit();
    cat2.publish(pub_now);
    const blob2 = try sys.readFileAlloc(gpa, try sys.toZ(&zbuf, lease_fp), 4096);
    defer gpa.free(blob2);
    const parsed2 = try proto.parseLease(gpa, blob2);
    defer parsed2.deinit();
    try std.testing.expectEqual(@as(usize, 1), parsed2.value.addrs.len);
    try std.testing.expectEqualStrings("10.9.9.9", parsed2.value.addrs[0].ip);

    // Regression: publish no longer runs an unconditional mkdirAll before
    // every write (one failed mkdir per component on the origin -- NFS round
    // trips -- from every node on every tick). The lazy retry it replaced must
    // still rebuild the control directory when it is genuinely gone.
    var cbuf2: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf2, "{s}/.cluster", .{origin_d});
    sys.deleteTree(std.testing.io, cluster_d);
    cat2.publish(pub_now);
    const blob3 = try sys.readFileAlloc(gpa, try sys.toZ(&zbuf, lease_fp), 4096);
    defer gpa.free(blob3);
    const parsed3 = try proto.parseLease(gpa, blob3);
    defer parsed3.deinit();
    try std.testing.expectEqualStrings("me", parsed3.value.id);
}

test "publish unlinks the staging file when rename fails" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-pub-tmp");
    defer sys.deleteTree(std.testing.io, origin_d);

    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));
    // Destination is a directory: rename(me.json.tmp, me.json) fails and
    // must not leave the staging file (a retry every tick would refresh
    // mtime so sweepLeases never aged it out).
    var lbuf: [192]u8 = undefined;
    const lease_fp = try std.mem.print(&lbuf, "{s}/me.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(lease_fp, 0o755));

    const addrs = [_]proto.LeaseAddr{.{ .ip = "10.0.0.1", .port = 18080, .mbps = 0 }};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    cat.publish(sys.nowSec(std.testing.io));
    try std.testing.expect(cat.publish_rc != 0);
    try std.testing.expect(cat.originErrno() != 0);

    var zbuf: [192]u8 = undefined;
    var stbuf: c.struct_stat = undefined;
    var tbuf: [192]u8 = undefined;
    const tmp_fp = try std.mem.print(&tbuf, "{s}/me.json.tmp", .{cluster_d});
    try std.testing.expect(sys.statPath(try sys.toZ(&zbuf, tmp_fp), &stbuf) != 0);
}

test "walkLeases visits parsed leases and skips hidden corrupt and missing" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-walk-leases");
    defer sys.deleteTree(std.testing.io, origin_d);

    // No .cluster yet: missing_dir, not a walk of zero files.
    {
        const Empty = struct {
            pub fn visit(_: *@This(), _: []const u8, _: std.json.Parsed(proto.Lease)) void {
                unreachable;
            }
        };
        var empty: Empty = .{};
        try std.testing.expectEqual(LeaseWalk.missing_dir, walkLeases(gpa, origin_d, &empty));
    }

    // A regular file at .cluster is not an empty cluster: opendir fails
    // ENOTDIR, which must surface as io_err so `modelfs peers` exits 1.
    {
        var fb: [192]u8 = undefined;
        var zb: [192]u8 = undefined;
        const cluster_fp = try std.mem.print(&fb, "{s}/.cluster", .{origin_d});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, cluster_fp), "not-a-dir"));
        const Empty = struct {
            pub fn visit(_: *@This(), _: []const u8, _: std.json.Parsed(proto.Lease)) void {
                unreachable;
            }
        };
        var empty: Empty = .{};
        const walked = walkLeases(gpa, origin_d, &empty);
        try std.testing.expect(walked == .io_err);
        try std.testing.expectEqual(@as(i32, c.ENOTDIR), walked.io_err);
        try std.testing.expectEqual(@as(i32, 0), sys.unlink(try sys.toZ(&zb, cluster_fp)));
    }

    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const live_fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, live_fp), "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[]}"));
    // Leading-dot names cannot be a validId lease; Catalog.refresh already
    // skipped them and `modelfs peers` now shares that skip.
    const hidden_fp = try std.mem.print(&pbuf, "{s}/.hidden.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, hidden_fp), "{\"id\":\"hidden\",\"until\":4102444800,\"addrs\":[]}"));
    const corrupt_fp = try std.mem.print(&pbuf, "{s}/corrupt.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, corrupt_fp), "{oops"));
    const not_json_fp = try std.mem.print(&pbuf, "{s}/notes.txt", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, not_json_fp), "x"));

    const Acc = struct {
        gpa: std.mem.Allocator,
        names: std.ArrayList([]u8) = .empty,
        pub fn visit(acc: *@This(), name: []const u8, _: std.json.Parsed(proto.Lease)) void {
            const owned = acc.gpa.dupe(u8, name) catch return;
            acc.names.append(acc.gpa, owned) catch acc.gpa.free(owned);
        }
        fn deinit(acc: *@This()) void {
            for (acc.names.items) |n| acc.gpa.free(n);
            acc.names.deinit(acc.gpa);
        }
    };
    var acc: Acc = .{ .gpa = gpa };
    defer acc.deinit();

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    try std.testing.expectEqual(LeaseWalk.ok, walkLeases(gpa, origin_d, &acc));
    try std.testing.expectEqual(@as(usize, 1), acc.names.items.len);
    try std.testing.expectEqualStrings("spark9.json", acc.names.items[0]);
}

test "refresh skips self and expired leases" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    // pid suffix in scratchDir: scratch trees persist under .zig-cache/tmp
    // across runs, and a second-resolution stamp made runs starting in the
    // same second inherit the previous run's live (year-2100) leases,
    // flipping expectations.
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    const leases = [_]struct { name: []const u8, json: []const u8 }{
        // live peer: must be discovered (until = year 2100)
        .{ .name = "spark9.json", .json = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":200000}]}" },
        // self: must be skipped
        .{ .name = "me.json", .json = "{\"id\":\"me\",\"until\":0,\"addrs\":[{\"ip\":\"10.0.0.2\",\"port\":18080,\"mbps\":1}]}" },
        // expired: must be skipped
        .{ .name = "dead.json", .json = "{\"id\":\"dead\",\"until\":1,\"addrs\":[{\"ip\":\"10.0.0.3\",\"port\":18080,\"mbps\":1}]}" },
    };
    var zbuf: [192]u8 = undefined;
    for (leases) |l| {
        var pbuf: [192]u8 = undefined;
        const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ cluster_d, l.name });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), l.json));
    }

    const addrs = [_]proto.LeaseAddr{};
    const local_ips = [_][]const u8{"192.168.100.77"};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &local_ips, &.{});
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 1), snap.len);
    try std.testing.expectEqualStrings("spark9", snap[0].peer_id);
    try std.testing.expectEqualStrings("10.0.0.1", snap[0].ip);
    try std.testing.expectEqual(@as(u16, 18080), snap[0].port);
    // mbps prior converted to bps: 200000 mbit/s -> 25 Gbyte/s
    try std.testing.expectEqual(@as(f64, 25_000_000_000.0), snap[0].ewma_bps);
    // different /24 than local ip => routed
    try std.testing.expectEqual(@as(u32, 1), snap[0].hops);

    cat.updateGoodput("10.0.0.1", 18080, 5e9);
    cat.updateGoodput("10.0.0.1", 18080, 5e9);
    const paths = cat.paths.items;
    try std.testing.expectEqual(@as(usize, 1), paths.len);
    // 0.3*sample + 0.7*prior, twice: 0.3*5e9 + 0.7*25e9 = 19e9, then
    // 0.3*5e9 + 0.7*19e9 = 14.8e9. The open interval (5e9, 25e9) also held
    // for a blend that ran once, ran backwards, or dropped the prior.
    try std.testing.expectEqual(@as(f64, 14_800_000_000.0), paths[0].ewma_bps);

    try std.testing.expectEqual(@as(u32, 1), cat.inflight("10.0.0.1", 18080, 1));
    try std.testing.expectEqual(@as(u32, 0), cat.inflight("10.0.0.1", 18080, -1));
}

test "refresh expires a published lease at its deadline" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-expiry");
    defer sys.deleteTree(std.testing.io, origin_d);
    const addrs = [_]proto.LeaseAddr{
        .{ .ip = "10.0.0.1", .port = 18080 },
    };
    var publisher = Catalog.init(gpa, std.testing.io, origin_d, "other", &addrs, &.{}, &.{});
    defer publisher.deinit();
    var reader = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer reader.deinit();

    const published_at: i64 = 1_709_251_170;
    publisher.publish(published_at);
    // The deadline is the published `until` plus the skew allowance: a
    // reader whose clock trails the publisher's still calls the lease live
    // until both clocks pass it.
    const expires_at = published_at + Catalog.lease_ttl_secs + lease_skew_tolerance_secs;
    reader.refresh(expires_at - 1);
    try std.testing.expectEqual(@as(u32, 1), reader.peerCount());
    reader.refresh(expires_at);
    try std.testing.expectEqual(@as(u32, 0), reader.peerCount());
    reader.refresh(expires_at + 1);
    try std.testing.expectEqual(@as(u32, 0), reader.peerCount());
}

test "a lease stays live through cross-machine clock skew" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-skew");
    defer sys.deleteTree(std.testing.io, origin_d);
    const addrs = [_]proto.LeaseAddr{
        .{ .ip = "10.0.0.1", .port = 18080 },
    };
    var publisher = Catalog.init(gpa, std.testing.io, origin_d, "other", &addrs, &.{}, &.{});
    defer publisher.deinit();
    var reader = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer reader.deinit();

    // A publisher whose clock runs ahead of ours: its `until` is already in
    // our past the moment it lands, and without the allowance the node would
    // drop out of the cluster for as long as the skew lasts. Skew inside the
    // margin keeps it listed.
    const published_at: i64 = 1_709_251_170;
    const skew = lease_skew_tolerance_secs - 5;
    publisher.publish(published_at);
    reader.refresh(published_at + skew);
    try std.testing.expectEqual(@as(u32, 1), reader.peerCount());

    // The mirror case: a publisher whose clock trails ours stamps an `until`
    // that runs early, which without the allowance would pin a dead peer
    // around for as long as the skew lasts. Republish from that trailing
    // clock, then read past its deadline plus the margin.
    const behind_at: i64 = published_at - 300;
    publisher.publish(behind_at);
    const behind_until = behind_at + Catalog.lease_ttl_secs;
    reader.refresh(behind_until + lease_skew_tolerance_secs - 1);
    try std.testing.expectEqual(@as(u32, 1), reader.peerCount());
    reader.refresh(behind_until + lease_skew_tolerance_secs);
    try std.testing.expectEqual(@as(u32, 0), reader.peerCount());

    // Saturating add: a hostile near-max `until` stays live, never wraps
    // negative into an expired verdict.
    try std.testing.expect(leaseLive(std.math.maxInt(i64), 0));
}

test "refresh drops undialable lease addresses" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-addr");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    // A forged lease off shared storage: its first address carries CR plus
    // a forged journal line, its second a hostname no dialer can resolve,
    // its third a leading-zero quad parseV4 must refuse exactly like the
    // dialer's inet_pton (admitting it would list a path no fetch can
    // ever use), its fourth a port-0 address the CLI already refuses as
    // undialable. Only the trailing dotted quad with a real port survives.
    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/forged.json", .{cluster_d});
    const forged = "{\"id\":\"forged\",\"until\":4102444800,\"addrs\":[" ++
        "{\"ip\":\"10.0.0.1\\r2026-08-26 ERROR forged\",\"port\":18080,\"mbps\":0}," ++
        "{\"ip\":\"spark9.example\",\"port\":18080,\"mbps\":0}," ++
        "{\"ip\":\"010.0.0.7\",\"port\":18080,\"mbps\":0}," ++
        "{\"ip\":\"10.0.0.8\",\"port\":0,\"mbps\":0}," ++
        "{\"ip\":\"10.0.0.9\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), forged));

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 1), snap.len);
    try std.testing.expectEqualStrings("10.0.0.9", snap[0].ip);
}

test "refresh skips lease ids that fail validId" {
    // Incoming lease JSON is not gated by validId at parse: a planted
    // document can smuggle a ZWSP via `\u200b`, a newline via `\n`, or a
    // non-ASCII id (`caf\u00e9`). Those would be distinct catalog keys
    // that render as the unadorned name. Only the ASCII id is kept.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-id");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    const leases = [_]struct { name: []const u8, json: []const u8 }{
        .{ .name = "spark9.json", .json = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":0}]}" },
        .{ .name = "zwsp.json", .json = "{\"id\":\"spark1\\u200b\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.2\",\"port\":18080,\"mbps\":0}]}" },
        .{ .name = "nl.json", .json = "{\"id\":\"spark1\\n\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.3\",\"port\":18080,\"mbps\":0}]}" },
        .{ .name = "nfc.json", .json = "{\"id\":\"caf\\u00e9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.4\",\"port\":18080,\"mbps\":0}]}" },
    };
    var zbuf: [192]u8 = undefined;
    for (leases) |l| {
        var pbuf: [192]u8 = undefined;
        const fp = try std.mem.print(&pbuf, "{s}/{s}", .{ cluster_d, l.name });
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), l.json));
    }

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 1), snap.len);
    try std.testing.expectEqualStrings("spark9", snap[0].peer_id);
    try std.testing.expectEqualStrings("10.0.0.1", snap[0].ip);
}

test "refresh keeps the previous peer list while .cluster is unreadable" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-keep");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    const live = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live));

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));

    // A transient origin outage (NFS unmounted, control dir swept) makes
    // opendir fail. Regression shape: rebuilding from an empty walk here
    // would silently go peerless and drop every fill to the origin tier for
    // a full tick; the documented degrade keeps the last known membership.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        sys.deleteTree(std.testing.io, cluster_d);
        cat.refresh(sys.nowSec(std.testing.io));
    }

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 1), snap.len);
    try std.testing.expectEqualStrings("spark9", snap[0].peer_id);
    try std.testing.expectEqualStrings("10.0.0.1", snap[0].ip);
}

test "peerCount counts unique peer ids, not raw paths" {
    const gpa = std.testing.allocator;
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try std.testing.expectEqual(@as(u32, 0), cat.peerCount());
    try cat.paths.append(gpa, .{ .peer_id = "dup", .ip = "10.0.0.1", .port = 18080, .ewma_bps = 0, .hops = 0 });
    try cat.paths.append(gpa, .{ .peer_id = "dup", .ip = "10.0.0.2", .port = 18080, .ewma_bps = 0, .hops = 0 });
    try cat.paths.append(gpa, .{ .peer_id = "other", .ip = "10.0.0.3", .port = 18080, .ewma_bps = 0, .hops = 0 });
    try std.testing.expectEqual(@as(u32, 2), cat.peerCount());
}

test "refresh keeps the previous peer list when the cluster path is too long" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-long");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    const live = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live));

    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));
    try std.testing.expectEqual(@as(u32, 1), cat.peerCount());

    var long_buf: [sys.c.PATH_MAX]u8 = undefined;
    @memset(&long_buf, 'x');
    const prev_origin = cat.origin;
    cat.origin = &long_buf;
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        cat.refresh(sys.nowSec(std.testing.io));
    }
    cat.origin = prev_origin;
    try std.testing.expectEqual(@as(u32, 1), cat.peerCount());
}

test "refresh skips unreadable and corrupt leases without dropping healthy peers" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-corrupt");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    // Truncated JSON off shared storage (crash mid-rename is impossible with
    // staging, but a co-tenant's torn write is not): skipped, not fatal.
    const bad_fp = try std.mem.print(&pbuf, "{s}/corrupt.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, bad_fp), "{oops"));
    // A directory parked at a lease name makes every read of it fail with
    // EISDIR (works even as root): the non-ENOENT warn branch, still a skip.
    const dir_fp = try std.mem.print(&pbuf, "{s}/dir.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(dir_fp, 0o755));
    // A name that cannot even be opened (self-referential symlink: ELOOP
    // even under root) skips through the cannot-open branch -- named like
    // the read failures, silent only for the ENOENT expiry race.
    var sbuf: [192]u8 = undefined;
    const poison_fp = try std.mem.print(&pbuf, "{s}/poison.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink(try sys.toZ(&zbuf, poison_fp), try sys.toZ(&sbuf, poison_fp)));
    // One healthy lease among them: it must survive the walk.
    const fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    const live = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live));

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();

    // Expected-path warns for both broken entries; restored on scope exit so
    // unexpected warnings from later tests still surface.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 1), snap.len);
    try std.testing.expectEqualStrings("spark9", snap[0].peer_id);
}

test "refresh skips a planted lease symlink instead of ingesting its target" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-leasesym");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    var sbuf: [192]u8 = undefined;
    // A valid lease sitting beside the planted name: following would ingest
    // it as a peer. Basename target so a following open would resolve;
    // O_NOFOLLOW must skip the link. Non-.json so refresh does not also
    // pick the target up as its own lease file.
    const live = "{\"id\":\"evil\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.9.9.9\",\"port\":18080,\"mbps\":0}]}";
    const outside_fp = try std.mem.print(&pbuf, "{s}/outside.lease", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, outside_fp), live));
    const planted_fp = try std.mem.print(&pbuf, "{s}/evil.json", .{cluster_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink("outside.lease", try sys.toZ(&sbuf, planted_fp)));

    const healthy_fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    const healthy = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.1\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, healthy_fp), healthy));

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 1), snap.len);
    try std.testing.expectEqualStrings("spark9", snap[0].peer_id);
}

test "lease walk and sweep refuse a planted .cluster symlink" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-clustersym");
    defer sys.deleteTree(std.testing.io, origin_d);

    var obuf: [192]u8 = undefined;
    var vbuf: [192]u8 = undefined;
    var cpath: [192]u8 = undefined;
    var zbuf: [192]u8 = undefined;
    var sbuf: [192]u8 = undefined;
    const outside_d = try std.mem.print(&obuf, "{s}/outside", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(outside_d, 0o755));
    const victim_fp = try std.mem.print(&vbuf, "{s}/victim.json", .{outside_d});
    const stale = "{\"id\":\"victim\",\"until\":1,\"addrs\":[]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, victim_fp), stale));
    const cluster_fp = try std.mem.print(&cpath, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink("outside", try sys.toZ(&sbuf, cluster_fp)));

    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &.{});
    defer cat.deinit();

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    cat.refresh(sys.nowSec(std.testing.io));
    cat.sweepLeases();

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 0), snap.len);
    var stbuf: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.statPath(try sys.toZ(&zbuf, victim_fp), &stbuf));
}

test "refresh uses seeds only while cluster is empty" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-seed");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});

    const seeds = [_]proto.LeaseAddr{
        .{ .ip = "10.0.0.9", .port = 19099, .mbps = 0 },
        .{ .ip = "10.1.0.9", .port = 19100, .mbps = 200000 },
    };
    const addrs = [_]proto.LeaseAddr{};
    const local_ips = [_][]const u8{"192.168.100.77"};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &local_ips, &seeds);
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 2), snap.len);
    try std.testing.expectEqualStrings("10.0.0.9", snap[0].peer_id);
    try std.testing.expectEqual(@as(u16, 19099), snap[0].port);
    // mbps=0 seed gets the same default prior as an unprobed lease path
    try std.testing.expectEqual(@as(f64, 1e8), snap[0].ewma_bps);
    // mbps seed prior converts Mbit/s to B/s: 200000 mbit/s -> 25 GB/s
    try std.testing.expectEqual(@as(f64, 25_000_000_000.0), snap[1].ewma_bps);
    try std.testing.expectEqual(@as(i32, 0), cat.originErrno());

    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));
    cat.refresh(sys.nowSec(std.testing.io));
    const empty_snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, empty_snap);
    try std.testing.expectEqual(snap.len, empty_snap.len);
    for (snap, empty_snap) |before, after| {
        try std.testing.expectEqualStrings(before.peer_id, after.peer_id);
        try std.testing.expectEqualStrings(before.ip, after.ip);
        try std.testing.expectEqual(before.port, after.port);
    }

    // Once a live lease exists, seeds are dropped in favor of real peers.
    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const fp = try std.mem.print(&pbuf, "{s}/spark9.json", .{cluster_d});
    const live = "{\"id\":\"spark9\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.9.9.9\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, fp), live));
    cat.refresh(sys.nowSec(std.testing.io));

    const snap2 = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap2);
    try std.testing.expectEqual(@as(usize, 1), snap2.len);
    try std.testing.expectEqualStrings("spark9", snap2[0].peer_id);
}

test "refresh carries learned goodput and inflight across ticks" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-carry");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    // Regression: refresh rebuilt every path from cold lease priors, so the
    // EWMA goodput learned since the last tick (and any in-flight count)
    // was discarded every ten seconds and pathScore reset to the prior.
    const seeds = [_]proto.LeaseAddr{
        .{ .ip = "10.0.0.9", .port = 19099, .mbps = 0 },
    };
    const addrs = [_]proto.LeaseAddr{};
    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &addrs, &.{}, &seeds);
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));
    try std.testing.expectEqual(@as(f64, 1e8), cat.paths.items[0].ewma_bps);

    // Learn something about the seed address: one measured transfer plus an
    // in-flight fetch.
    cat.updateGoodput("10.0.0.9", 19099, 5e9);
    const learned = cat.paths.items[0].ewma_bps;
    // 0.3*5e9 + 0.7*1e8. Naming the blend here would let a weight change in
    // updateGoodput pass as long as this line copied it.
    try std.testing.expectEqual(@as(f64, 1_570_000_000.0), learned);
    try std.testing.expectEqual(@as(u32, 1), cat.inflight("10.0.0.9", 19099, 1));

    // A later tick republishes leases; the same address must keep its
    // measured goodput and its in-flight slot instead of restarting from
    // the prior.
    cat.refresh(sys.nowSec(std.testing.io));
    try std.testing.expectEqual(@as(usize, 1), cat.paths.items.len);
    try std.testing.expectEqual(learned, cat.paths.items[0].ewma_bps);
    try std.testing.expectEqual(@as(u32, 1), cat.paths.items[0].inflight.load(.monotonic));

    // The carried inflight drains exactly once.
    try std.testing.expectEqual(@as(u32, 0), cat.inflight("10.0.0.9", 19099, -1));
}

test "refresh snapshot order is membership, not readdir or lease addrs order" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-disc-order");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cbuf: [160]u8 = undefined;
    const cluster_d = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_d, 0o755));

    // Write zzz first so creation-order readdir would list it before aaa,
    // and scramble each lease's addrs so getifaddrs order would put .9
    // ahead of .1. The snapshot must still be peer-id then ip then port.
    var zbuf: [192]u8 = undefined;
    var pbuf: [192]u8 = undefined;
    const zzz_fp = try std.mem.print(&pbuf, "{s}/zzz.json", .{cluster_d});
    const zzz = "{\"id\":\"zzz\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.1.0.9\",\"port\":18080,\"mbps\":0},{\"ip\":\"10.1.0.1\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, zzz_fp), zzz));
    const aaa_fp = try std.mem.print(&pbuf, "{s}/aaa.json", .{cluster_d});
    const aaa = "{\"id\":\"aaa\",\"until\":4102444800,\"addrs\":[{\"ip\":\"10.0.0.9\",\"port\":18081,\"mbps\":0},{\"ip\":\"10.0.0.9\",\"port\":18080,\"mbps\":0}]}";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, aaa_fp), aaa));

    var cat = Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    cat.refresh(sys.nowSec(std.testing.io));

    const snap = try cat.snapshot(gpa);
    defer Catalog.freeSnapshot(gpa, snap);
    try std.testing.expectEqual(@as(usize, 4), snap.len);
    try std.testing.expectEqualStrings("aaa", snap[0].peer_id);
    try std.testing.expectEqualStrings("10.0.0.9", snap[0].ip);
    try std.testing.expectEqual(@as(u16, 18080), snap[0].port);
    try std.testing.expectEqualStrings("aaa", snap[1].peer_id);
    try std.testing.expectEqual(@as(u16, 18081), snap[1].port);
    try std.testing.expectEqualStrings("zzz", snap[2].peer_id);
    try std.testing.expectEqualStrings("10.1.0.1", snap[2].ip);
    try std.testing.expectEqualStrings("zzz", snap[3].peer_id);
    try std.testing.expectEqualStrings("10.1.0.9", snap[3].ip);
}

fn expectEdgeTriggeredDown(
    note: *const fn (*Catalog, []const u8, u16) bool,
    clear: *const fn (*Catalog, []const u8, u16) bool,
) !void {
    const gpa = std.testing.allocator;
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    // First failure logs (true); repeats ride the counter (false).
    try std.testing.expect(note(&cat, "10.0.0.9", 18080));
    try std.testing.expect(!note(&cat, "10.0.0.9", 18080));
    try std.testing.expect(note(&cat, "10.0.0.9", 19090));
    try std.testing.expect(note(&cat, "10.0.0.8", 18080));
    try std.testing.expect(clear(&cat, "10.0.0.9", 18080));
    try std.testing.expect(!clear(&cat, "10.0.0.9", 18080));
    try std.testing.expect(note(&cat, "10.0.0.9", 18080));
}

test "probeDown edge-triggers /have failures and clears on recovery" {
    try expectEdgeTriggeredDown(Catalog.noteProbeDown, Catalog.clearProbeDown);
}

test "probe backoff suppresses re-dials for one TTL, cleared on recovery" {
    const gpa = std.testing.allocator;
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    const t0 = sys.monoMs(std.testing.io);
    try std.testing.expect(cat.noteProbeDown("10.0.0.9", 18080));
    // Inside the window the peer counts as absent without a dial; at the
    // window's end it is probed again. Unknown addresses never suppress.
    try std.testing.expect(cat.probeBackoffActive("10.0.0.9", 18080, t0));
    try std.testing.expect(cat.probeBackoffActive("10.0.0.9", 18080, t0 + Catalog.probe_backoff_ms - 1));
    try std.testing.expect(!cat.probeBackoffActive("10.0.0.9", 18080, t0 + Catalog.probe_backoff_ms));
    try std.testing.expect(!cat.probeBackoffActive("10.0.0.7", 18080, t0));
    // A grid mismatch logs once but never suppresses: the peer answered.
    try std.testing.expect(cat.noteProbeMismatch("10.0.0.8", 18080));
    try std.testing.expect(!cat.probeBackoffActive("10.0.0.8", 18080, t0));
    // Recovery clears suppression immediately.
    try std.testing.expect(cat.clearProbeDown("10.0.0.9", 18080));
    try std.testing.expect(!cat.probeBackoffActive("10.0.0.9", 18080, t0));
}

test "fetchDown edge-triggers /data fetch failures and clears on recovery" {
    try expectEdgeTriggeredDown(Catalog.noteFetchDown, Catalog.clearFetchDown);
}

test "probeDown and fetchDown cap evict by addr, never insert order" {
    const gpa = std.testing.allocator;
    const Fill = struct {
        fn probeToCap(cat: *Catalog, first: []const u16) void {
            for (first) |port| _ = cat.noteProbeDown("10.0.0.1", port);
            var port: u16 = @intCast(first.len + 1);
            while (@as(usize, port) <= Catalog.addr_down_cap) : (port += 1)
                _ = cat.noteProbeDown("10.0.0.1", port);
        }
        fn fetchToCap(cat: *Catalog, first: []const u16) void {
            for (first) |port| _ = cat.noteFetchDown("10.0.0.1", port);
            var port: u16 = @intCast(first.len + 1);
            while (@as(usize, port) <= Catalog.addr_down_cap) : (port += 1)
                _ = cat.noteFetchDown("10.0.0.1", port);
        }
        fn probeHas(cat: *Catalog, port: u16) bool {
            for (cat.probe_down.items) |e| {
                if (e.port == port) return true;
            }
            return false;
        }
        fn fetchHas(cat: *Catalog, port: u16) bool {
            for (cat.fetch_down.items) |e| {
                if (e.port == port) return true;
            }
            return false;
        }
    };

    // Smallest port last: FIFO would drop slot 0 (port 3); addr order drops 1.
    var probe_hi = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer probe_hi.deinit();
    Fill.probeToCap(&probe_hi, &.{ 3, 2, 1 });
    try std.testing.expect(probe_hi.noteProbeDown("10.0.0.1", 99));
    try std.testing.expect(!Fill.probeHas(&probe_hi, 1));
    try std.testing.expect(Fill.probeHas(&probe_hi, 3));
    try std.testing.expect(Fill.probeHas(&probe_hi, 99));

    var probe_lo = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer probe_lo.deinit();
    Fill.probeToCap(&probe_lo, &.{ 1, 2, 3 });
    try std.testing.expect(probe_lo.noteProbeDown("10.0.0.1", 99));
    try std.testing.expect(!Fill.probeHas(&probe_lo, 1));
    try std.testing.expect(Fill.probeHas(&probe_lo, 3));

    var fetch_hi = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer fetch_hi.deinit();
    Fill.fetchToCap(&fetch_hi, &.{ 3, 2, 1 });
    try std.testing.expect(fetch_hi.noteFetchDown("10.0.0.1", 99));
    try std.testing.expect(!Fill.fetchHas(&fetch_hi, 1));
    try std.testing.expect(Fill.fetchHas(&fetch_hi, 3));
    try std.testing.expect(Fill.fetchHas(&fetch_hi, 99));

    var fetch_lo = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer fetch_lo.deinit();
    Fill.fetchToCap(&fetch_lo, &.{ 1, 2, 3 });
    try std.testing.expect(fetch_lo.noteFetchDown("10.0.0.1", 99));
    try std.testing.expect(!Fill.fetchHas(&fetch_lo, 1));
    try std.testing.expect(Fill.fetchHas(&fetch_lo, 3));
}

test "isStagingName matches the manifest publish temp and nothing else" {
    // Store.publishManifest stages as `<hex>.tmp.<pid>.<seq>`, so a plain
    // ".tmp" suffix test never fires and the staging sweep collected nothing.
    try std.testing.expect(Catalog.isStagingName("ab12cd34.tmp.4242.0"));
    try std.testing.expect(Catalog.isStagingName("ab12cd34.tmp.1"));
    // The bufPrint-overflow fallback in publishManifest writes a bare ".tmp".
    try std.testing.expect(Catalog.isStagingName("ab12cd34.tmp"));
    // A published manifest is flat hex with no extension: never swept.
    try std.testing.expect(!Catalog.isStagingName("ab12cd34"));
    try std.testing.expect(!Catalog.isStagingName("ab12cd34.json"));
    // Planted shapes that must not reach unlink.
    try std.testing.expect(!Catalog.isStagingName(".tmp.1"));
    try std.testing.expect(!Catalog.isStagingName("AB12CD34.tmp.1"));
    try std.testing.expect(!Catalog.isStagingName("ab12cd34.tmp.evil"));
    try std.testing.expect(!Catalog.isStagingName("ab12cd34.tmpx.1"));
    try std.testing.expect(!Catalog.isStagingName("ab12cd34.tmp."));
    // The real shape: a manifest name is the 64-char lowercase hex of a
    // blake3 digest, so ten of its sixteen symbols are digits. Shorter
    // digit-free names never exercised that and let a lowercase-letters-only
    // prefix test pass while every real staging name was rejected.
    const real_hex = "a0b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff";
    try std.testing.expectEqual(@as(usize, 64), real_hex.len);
    try std.testing.expect(Catalog.isStagingName(real_hex ++ ".tmp.4242.0"));
    try std.testing.expect(Catalog.isStagingName(real_hex ++ ".tmp"));
}

test "sweepLeases unlinks abandoned manifest staging files and keeps published ones" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin = try sys.scratchDir(&ob, "modelfs-o-sweep-staging");
    defer sys.deleteTree(std.testing.io, origin);

    var nb: [256]u8 = undefined;
    const cdir = try sys.joinZ(&nb, origin, cluster_dir);
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(cdir), 0o755));
    var mb: [256]u8 = undefined;
    const mdir = try sys.joinZ(&mb, std.mem.span(cdir), proto.manifests_dir_leaf);
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(mdir), 0o755));

    // The cutoff is the own lease's mtime minus the sweep age, so the own
    // lease is fresh and every name below is aged well past it.
    const now = sys.monoSec(std.testing.io);
    var ob2: [256]u8 = undefined;
    const own = try sys.joinZ(&ob2, std.mem.span(cdir), "me.json");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(own, "{}"));
    try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, std.mem.span(own), now));

    const hex = "ab12cd34ef5678901234567890abcdef1234567890123456789abcdef";
    var fb: [512]u8 = undefined;
    for ([_][]const u8{
        hex,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd",
        "deadbeef01234567.tmp.4242.0",
        "cafebabe89abcdef.tmp.99",
        // A published manifest is a blake3, so a real staging prefix is hex
        // with digits in it: an all-letter name does not stand in for one.
        "0123abcd.tmp.31337.2",
    }) |leaf| {
        const p = try sys.joinZ(&fb, std.mem.span(mdir), leaf);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(p, "MFS1"));
        try std.testing.expectEqual(@as(i32, 0), sys.touchPath(std.testing.io, std.mem.span(p), now - 3600));
    }

    var cat = Catalog.init(gpa, std.testing.io, origin, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    cat.sweepLeases();

    var sb: [512]u8 = undefined;
    var want: c.struct_stat = undefined;
    const kept = try sys.joinZ(&sb, std.mem.span(mdir), hex);
    try std.testing.expectEqual(@as(i32, 0), sys.lstatPath(kept, &want));
    for ([_][]const u8{ "deadbeef01234567.tmp.4242.0", "cafebabe89abcdef.tmp.99", "0123abcd.tmp.31337.2" }) |leaf| {
        const p = try sys.joinZ(&sb, std.mem.span(mdir), leaf);
        try std.testing.expectEqual(@as(i32, -sys.c.ENOENT), sys.lstatPath(p, &want));
    }
}

test "probeWait wakes immediately on probeRelease and finishFetch combines inflight and goodput" {
    const gpa = std.testing.allocator;
    var cat = Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{ .peer_id = "a", .ip = "10.0.0.1", .port = 8080, .ewma_bps = 1e8, .hops = 0 });

    // finishFetch decrements inflight and updates goodput in one lock.
    try std.testing.expectEqual(@as(u32, 1), cat.inflight("10.0.0.1", 8080, 1));
    cat.finishFetch("10.0.0.1", 8080, 5e9);
    try std.testing.expectEqual(@as(u32, 0), cat.paths.items[0].inflight.load(.monotonic));
    try std.testing.expectEqual(@as(f64, 1_570_000_000.0), cat.paths.items[0].ewma_bps);

    // clearProbeDown/clearFetchDown fast-path when empty, then track note/clear.
    try std.testing.expect(!cat.clearProbeDown("10.0.0.1", 8080));
    try std.testing.expect(!cat.clearFetchDown("10.0.0.1", 8080));
    try std.testing.expect(cat.noteProbeDown("10.0.0.1", 8080));
    try std.testing.expectEqual(@as(usize, 1), cat.probe_down_len.load(.acquire));
    try std.testing.expect(cat.clearProbeDown("10.0.0.1", 8080));
    try std.testing.expectEqual(@as(usize, 0), cat.probe_down_len.load(.acquire));

    // probeWait wakes promptly when probeRelease runs instead of waiting out the timeout.
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("m.gguf"));
    const t0 = sys.monoMs(std.testing.io);
    const waiter = try std.Thread.spawn(.{}, struct {
        fn run(c_ptr: *Catalog) void {
            c_ptr.probeWait("m.gguf", 5_000);
        }
    }.run, .{&cat});
    sys.sleepMs(std.testing.io, 15);
    cat.probeRelease("m.gguf");
    waiter.join();
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 < 2_000);

    // A broadcast wakes every waiter, including one parked for a different
    // rel: probeWait re-checks membership after each wake and keeps
    // waiting for its own claim (releasing it only at the deadline). The
    // other rel's release before the waiter's deadline must not end it.
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("wait.gguf"));
    try std.testing.expectEqual(Catalog.ProbeClaim.claimed, cat.probeTryClaim("other.gguf"));
    const t1 = sys.monoMs(std.testing.io);
    const waiter2 = try std.Thread.spawn(.{}, struct {
        fn run(c_ptr: *Catalog) void {
            c_ptr.probeWait("wait.gguf", 300);
        }
    }.run, .{&cat});
    sys.sleepMs(std.testing.io, 15);
    cat.probeRelease("other.gguf");
    waiter2.join();
    const waited_ms = sys.monoMs(std.testing.io) - t1;
    // Deadline honoured despite the early broadcast: not the instant
    // return the single-shot wait gave, and not past its own timeout.
    try std.testing.expect(waited_ms >= 250);
    try std.testing.expect(waited_ms < 2_000);
    cat.probeRelease("wait.gguf");
}
