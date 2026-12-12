//! Peer HTTP server (/ping, /have, /data) and fetch client: bearer auth,
//! bounded head reads, range hydration, and zero-copy streaming.
const std = @import("std");
const piece = @import("piece.zig");
const proto = @import("proto.zig");
const sys = @import("sys.zig");
const store_mod = @import("store.zig");
const discover = @import("discover.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const c = @import("c.zig").c;

pub const Server = struct {
    /// Max concurrent server handlers and max `fillFromPeers` probe workers.
    const max_inflight: u32 = 16;

    gpa: std.mem.Allocator,
    io: std.Io,
    psk: []const u8,
    store: *store_mod.Store,
    listen_fds: std.ArrayList(c_int) = .empty,
    /// Guards `listen_fds` between `serve()` spawner and `stop()`;
    /// `bindAll` runs single-threaded before either exists.
    fds_mu: std.Io.Mutex = .init,
    running: std.atomic.Value(bool) = .init(true),
    http_inflight: std.atomic.Value(u32) = .init(0),
    /// Live accept loops (+1 on entry, -1 on exit) to verify `serve()` joins all.
    accept_loops: std.atomic.Value(u32) = .init(0),
    /// Monotonic ms of last rate-limited journal warn per event class
    /// (initialized to `-auth_warn_min_gap_ms` so first warn logs at uptime < 1s).
    /// Counters (`http_unauthorized`, `http_405`, `http_dropped`) remain exact;
    /// CAS in `claimWarn` caps journal output to 1 line per `auth_warn_min_gap_ms`.
    last_auth_warn_ms: std.atomic.Value(i64) = .init(-auth_warn_min_gap_ms),
    last_method_warn_ms: std.atomic.Value(i64) = .init(-auth_warn_min_gap_ms),
    /// Monotonic ms of last inflight-cap refusal warn (names source IP to
    /// distinguish single-peer flood from fleet overload; exact count in `http_dropped`).
    last_drop_warn_ms: std.atomic.Value(i64) = .init(-auth_warn_min_gap_ms),
    /// Lazy-cached SHA-256 of `psk` (0=init, 1=computing, 2=ready).
    psk_hash_state: std.atomic.Value(u8) = .init(0),
    psk_hash: [32]u8 = undefined,

    /// Bounded lazy worker pool (<= `max_inflight` threads) over a fixed ring
    /// buffer; reuses warm stacks without per-request thread spawn/teardown.
    pool_mu: std.Io.Mutex = .init,
    pool_cond: std.Io.Condition = .init,
    pool_queue: [max_inflight]ConnJob = undefined,
    pool_head: u32 = 0,
    pool_len: u32 = 0,
    pool_idle: u32 = 0,
    pool_spawned: u32 = 0,
    pool_closed: bool = false,
    /// Live detached pool workers (+1 before spawn, -1 at exit after `pool_mu` unlock).
    pool_alive: std.atomic.Value(u32) = .init(0),

    const ConnJob = struct {
        fd: c_int,
        peer: c.struct_sockaddr_in,
    };

    /// True while any handler or pool worker is active; shutdown drains until false.
    pub fn isBusy(self: *const Server) bool {
        return self.http_inflight.load(.acquire) != 0 or self.pool_alive.load(.acquire) != 0;
    }

    /// Signals idle pool workers to exit once any queued jobs drain. Idempotent.
    fn closePool(self: *Server) void {
        self.pool_mu.lockUncancelable(self.io);
        self.pool_closed = true;
        self.pool_cond.broadcast(self.io);
        self.pool_mu.unlock(self.io);
    }

    fn pskDigest(self: *Server) *const [32]u8 {
        if (self.psk_hash_state.load(.acquire) == 2) return &self.psk_hash;
        if (self.psk_hash_state.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
            self.psk_hash = proto.bearerDigest(self.psk);
            self.psk_hash_state.store(2, .release);
            return &self.psk_hash;
        }
        while (self.psk_hash_state.load(.acquire) != 2) std.atomic.spinLoopHint();
        return &self.psk_hash;
    }

    pub fn bindAll(self: *Server, specs: []const proto.LeaseAddr) !void {
        var seen_port: std.AutoHashMapUnmanaged(u16, void) = .empty;
        defer seen_port.deinit(self.gpa);
        for (specs) |a| {
            const entry = try seen_port.getOrPut(self.gpa, a.port);
            if (entry.found_existing) continue;
            try self.bindOne("0.0.0.0", a.port);
        }
    }

    fn bindOne(self: *Server, ip: []const u8, port: u16) !void {
        var addr: c.struct_sockaddr_in = undefined;
        sockaddrV4(ip, port, &addr) catch return error.BadIp;
        const fd = sys.socket(c.AF_INET, c.SOCK_STREAM, 0);
        if (fd < 0) return error.Socket;
        // SO_REUSEADDR only (fast restart past TIME_WAIT). Omit SO_REUSEPORT so
        // a second daemon fails loudly with EADDRINUSE instead of splitting traffic.
        sys.setReuseAddr(fd);
        if (sys.bind(fd, &addr) != 0) {
            sys.close(fd);
            return error.Bind;
        }
        if (sys.listen(fd, 128) != 0) {
            sys.close(fd);
            return error.Listen;
        }
        errdefer sys.close(fd);
        try self.listen_fds.append(self.gpa, fd);
        std.log.info("peer http on {s}:{d}", .{ ip, port });
    }

    /// Adopts an already-listening handover fd (no bind/listen). Refuses
    /// SO_REUSEPORT and sets CLOEXEC so `auto_unmount` cannot inherit it.
    pub fn adoptListenFd(self: *Server, fd: c_int) !void {
        var addr = std.mem.zeroes(c.struct_sockaddr_in);
        if (sys.getsockname(fd, &addr) != 0) return error.BadFd;
        if (!try sys.isListening(fd)) return error.NotListening;
        if (sys.reuseportIsOn(fd)) return error.ReusePort;
        if (sys.setCloexec(fd, true) != 0) return error.Cloexec;
        try self.listen_fds.append(self.gpa, fd);
    }

    pub fn setListenCloexec(self: *Server, on: bool) void {
        for (self.listen_fds.items) |fd| _ = sys.setCloexec(fd, on);
    }

    /// Drops `listen_fds` ownership without closing fds so `exec` inherits them.
    fn detachListenFds(self: *Server) void {
        self.listen_fds.deinit(self.gpa);
        self.listen_fds = .empty;
    }

    pub fn serve(self: *Server) void {
        var threads: std.ArrayList(std.Thread) = .empty;
        defer {
            for (threads.items) |t| t.join();
            threads.deinit(self.gpa);
            self.closePool();
        }
        // Hold `fds_mu` only during spawn, NOT across `t.join()` (would deadlock
        // `stop()`). Pre-reserve `threads` so an append failure cannot strand a loop.
        {
            self.fds_mu.lockUncancelable(self.io);
            defer self.fds_mu.unlock(self.io);
            threads.ensureTotalCapacity(self.gpa, self.listen_fds.items.len) catch {
                std.log.err("peer http: cannot allocate accept-loop registry; ports unserved", .{});
                return;
            };
            for (self.listen_fds.items) |fd| {
                const t = std.Thread.spawn(.{}, acceptLoop, .{ self, fd }) catch {
                    std.log.err("peer http: cannot start accept loop on fd {d}; port unserved", .{fd});
                    continue;
                };
                threads.appendAssumeCapacity(t);
            }
        }
    }

    pub fn stop(self: *Server) void {
        self.running.store(false, .release);
        self.closePool();
        self.fds_mu.lockUncancelable(self.io);
        defer self.fds_mu.unlock(self.io);
        for (self.listen_fds.items) |fd| {
            _ = c.shutdown(fd, c.SHUT_RDWR);
            sys.close(fd);
        }
        self.listen_fds.deinit(self.gpa);
        self.listen_fds = .empty;
    }
};

fn acceptLoop(self: *Server, fd: c_int) void {
    _ = self.accept_loops.fetchAdd(1, .monotonic);
    defer _ = self.accept_loops.fetchSub(1, .monotonic);
    var failing = false;
    while (self.running.load(.acquire)) {
        // Retain peer address for security-event logs.
        var peer: c.struct_sockaddr_in = undefined;
        const cfd = sys.accept(fd, &peer);
        if (cfd < 0) {
            if (!self.running.load(.acquire)) return;
            const e = sys.errno();
            // Exit if listener fd is unusable instead of spinning at 50 Hz.
            if (e == c.EBADF or e == c.EINVAL or e == c.ENOTSOCK) {
                std.log.warn("peer http: listen fd {d} unusable (errno {d}); port unserved", .{ fd, e });
                return;
            }
            // Log once per consecutive failure run (e.g. EMFILE/ENFILE).
            if (!failing) std.log.warn("peer http: accept failed (errno {d}); retrying", .{e});
            failing = true;
            sys.sleepMs(self.io, 20);
            continue;
        }
        if (failing) std.log.info("peer http: accept recovered", .{});
        failing = false;
        // Atomic claim-then-check across concurrent accept loops.
        if (self.http_inflight.fetchAdd(1, .monotonic) >= Server.max_inflight) {
            _ = self.http_inflight.fetchSub(1, .monotonic);
            // Count every refusal; rate-limit journal warn with source IP.
            _ = self.store.stats.http_dropped.fetchAdd(1, .monotonic);
            if (claimDropWarn(self, sys.monoMs(self.io))) {
                var abuf: [64]u8 = undefined;
                std.log.warn("peer http: refused connection from {s}; {d} handlers already inflight (cap {d})", .{
                    peerAddrText(peer, &abuf), self.http_inflight.load(.monotonic), Server.max_inflight,
                });
            }
            sys.close(cfd);
            continue;
        }
        dispatchConn(self, cfd, peer);
    }
}

/// Enqueues an admitted connection on the worker pool, lazily spawning up to
/// `Server.max_inflight` workers when idle workers cannot cover queued work.
fn dispatchConn(self: *Server, cfd: c_int, peer: c.struct_sockaddr_in) void {
    var need_spawn = false;
    {
        self.pool_mu.lockUncancelable(self.io);
        defer self.pool_mu.unlock(self.io);
        if (self.pool_closed or self.pool_len >= Server.max_inflight) {
            _ = self.http_inflight.fetchSub(1, .release);
            sys.close(cfd);
            return;
        }
        const tail = (self.pool_head + self.pool_len) % Server.max_inflight;
        self.pool_queue[tail] = .{ .fd = cfd, .peer = peer };
        self.pool_len += 1;
        if (self.pool_idle < self.pool_len and self.pool_spawned < Server.max_inflight) {
            self.pool_spawned += 1;
            _ = self.pool_alive.fetchAdd(1, .monotonic);
            need_spawn = true;
        }
        if (self.pool_idle > 0) self.pool_cond.signal(self.io);
    }
    if (!need_spawn) return;
    const t = std.Thread.spawn(.{}, poolWorker, .{self}) catch |err| {
        std.log.warn("peer http: connection worker spawn failed ({t})", .{err});
        var orphan_fds: [Server.max_inflight]c_int = undefined;
        var orphan_n: usize = 0;
        {
            self.pool_mu.lockUncancelable(self.io);
            defer self.pool_mu.unlock(self.io);
            self.pool_spawned -= 1;
            // No workers left to drain queue: close all queued fds so `http_inflight` clears.
            if (self.pool_spawned == 0) {
                while (self.pool_len > 0) {
                    orphan_fds[orphan_n] = self.pool_queue[self.pool_head].fd;
                    orphan_n += 1;
                    self.pool_head = (self.pool_head + 1) % Server.max_inflight;
                    self.pool_len -= 1;
                }
            }
        }
        for (orphan_fds[0..orphan_n]) |ofd| {
            _ = self.http_inflight.fetchSub(1, .release);
            sys.close(ofd);
        }
        _ = self.pool_alive.fetchSub(1, .release);
        return;
    };
    t.detach();
}

fn poolWorker(self: *Server) void {
    defer _ = self.pool_alive.fetchSub(1, .release);
    while (true) {
        const job: ?Server.ConnJob = blk: {
            self.pool_mu.lockUncancelable(self.io);
            defer self.pool_mu.unlock(self.io);
            while (self.pool_len == 0) {
                if (self.pool_closed) break :blk null;
                self.pool_idle += 1;
                self.pool_cond.waitUncancelable(self.io, &self.pool_mu);
                self.pool_idle -= 1;
            }
            const j = self.pool_queue[self.pool_head];
            self.pool_head = (self.pool_head + 1) % Server.max_inflight;
            self.pool_len -= 1;
            break :blk j;
        };
        const conn = job orelse return;
        handleConn(self, conn.fd, conn.peer);
    }
}

/// Steady-state peer socket send/recv timeout (ms). Head reads clamp it to the
/// head budget and must restore it before body streaming.
const sock_timeout_ms: u32 = 30_000;

/// Min gap (ms) between rate-limited journal warns (401/405/drop); counters stay exact.
const auth_warn_min_gap_ms: i64 = 1000;

/// CAS-claims one warn slot per `auth_warn_min_gap_ms` window across threads.
fn claimWarn(slot: *std.atomic.Value(i64), now_ms: i64) bool {
    const prev = slot.load(.monotonic);
    return now_ms -| prev >= auth_warn_min_gap_ms and
        slot.cmpxchgStrong(prev, now_ms, .monotonic, .monotonic) == null;
}

fn claimAuthWarn(self: *Server, now_ms: i64) bool {
    return claimWarn(&self.last_auth_warn_ms, now_ms);
}

fn claimMethodWarn(self: *Server, now_ms: i64) bool {
    return claimWarn(&self.last_method_warn_ms, now_ms);
}

fn claimDropWarn(self: *Server, now_ms: i64) bool {
    return claimWarn(&self.last_drop_warn_ms, now_ms);
}

test "claimDropWarn keeps its own window" {
    var srv = Server{ .gpa = std.testing.allocator, .io = std.testing.io, .psk = "x", .store = undefined };
    try std.testing.expect(claimDropWarn(&srv, 3_000));
    try std.testing.expect(!claimDropWarn(&srv, 3_500));
    // Independent slot from 401/405 (shares `auth_warn_min_gap_ms` only).
    try std.testing.expect(claimAuthWarn(&srv, 3_000));
    try std.testing.expect(!claimAuthWarn(&srv, 3_500));
}

test "claimAuthWarn allows one line per gap window" {
    var srv = Server{ .gpa = std.testing.allocator, .io = std.testing.io, .psk = "x", .store = undefined };
    // First rejection in a fresh server may always log.
    try std.testing.expect(claimAuthWarn(&srv, 1_000));
    // A second rejection inside the window is throttled, even from a
    // different "thread" (a new CAS attempt).
    try std.testing.expect(!claimAuthWarn(&srv, 1_500));
    // Exactly at the gap boundary the window is open again.
    try std.testing.expect(!claimAuthWarn(&srv, 1_999));
    try std.testing.expect(claimAuthWarn(&srv, 2_000));
    // A stale sample must not re-open the window once it is closed.
    try std.testing.expect(!claimAuthWarn(&srv, 2_500));
}

test "claimMethodWarn allows one line per gap window" {
    // Same window as 401: the counter stays exact, the journal is capped.
    var srv = Server{ .gpa = std.testing.allocator, .io = std.testing.io, .psk = "x", .store = undefined };
    try std.testing.expect(claimMethodWarn(&srv, 1_000));
    try std.testing.expect(!claimMethodWarn(&srv, 1_500));
    try std.testing.expect(!claimMethodWarn(&srv, 1_999));
    try std.testing.expect(claimMethodWarn(&srv, 2_000));
    try std.testing.expect(!claimMethodWarn(&srv, 2_500));
    // The two warn clocks are independent: a 405 must not starve a 401.
    try std.testing.expect(claimAuthWarn(&srv, 1_000));
}

test "claim*Warn allows first warning during the first second of uptime" {
    var srv = Server{ .gpa = std.testing.allocator, .io = std.testing.io, .psk = "x", .store = undefined };
    try std.testing.expect(claimAuthWarn(&srv, 0));
    try std.testing.expect(!claimAuthWarn(&srv, 500));
    try std.testing.expect(claimAuthWarn(&srv, 1_000));

    try std.testing.expect(claimMethodWarn(&srv, 250));
    try std.testing.expect(!claimMethodWarn(&srv, 900));

    try std.testing.expect(claimDropWarn(&srv, 500));
    try std.testing.expect(!claimDropWarn(&srv, 1_499));
    try std.testing.expect(claimDropWarn(&srv, 1_500));
}

test "checkRangeReply rejects full-u64 inclusive range without saturating" {
    const head =
        "HTTP/1.1 206 Partial Content\r\n" ++
        "Content-Range: bytes 0-18446744073709551615/*\r\n" ++
        "Content-Length: 18446744073709551615\r\n\r\n";
    try std.testing.expectError(
        error.LengthMismatch,
        checkRangeReply(head, 0, std.math.maxInt(u64)),
    );
    // Boundary cases: 1-byte range at maxInt(u64) and max u64-fitting span.
    const top_head =
        "HTTP/1.1 206 Partial Content\r\n" ++
        "Content-Range: bytes 18446744073709551615-18446744073709551615/*\r\n" ++
        "Content-Length: 1\r\n\r\n";
    try std.testing.expectEqual(@as(u64, 1), try checkRangeReply(top_head, std.math.maxInt(u64), std.math.maxInt(u64)));
    const max_head =
        "HTTP/1.1 206 Partial Content\r\n" ++
        "Content-Range: bytes 0-18446744073709551614/*\r\n" ++
        "Content-Length: 18446744073709551615\r\n\r\n";
    try std.testing.expectEqual(std.math.maxInt(u64), try checkRangeReply(max_head, 0, std.math.maxInt(u64) - 1));
    // A length that disagrees by one on an ordinary range still mismatches.
    const short_head =
        "HTTP/1.1 206 Partial Content\r\n" ++
        "Content-Range: bytes 0-15/*\r\n" ++
        "Content-Length: 15\r\n\r\n";
    try std.testing.expectError(error.LengthMismatch, checkRangeReply(short_head, 0, 15));
}

/// Peer socket SO_RCVBUF/SO_SNDBUF (matched on accept and dial sides).
const sock_buf_bytes: c_int = 2 * 1024 * 1024;

/// Total outbound dial budget (ms), preventing multi-minute blackholed connects.
const dial_timeout_ms: u32 = 15_000;

/// Total elapsed budget (ms) for reading one request/response head; bounds
/// slow-dribble attacks that would otherwise keep resetting SO_RCVTIMEO.
const head_deadline_ms: i64 = 10_000;

/// Max wire origin-relative path length in bytes (matches PATH_MAX join limit).
pub const max_rel_bytes: usize = c.PATH_MAX;

/// Max request head bytes: 3x `max_rel_bytes` (worst-case %XX) + `max_psk_bytes`
/// + 512 B framing slack. Shared by `sendRequest` and `handleConn`.
const max_head_bytes: usize = max_rel_bytes * 3 + proto.max_psk_bytes + 512;

/// Whole-body elapsed budget (read or served): base + 1 s/MiB (8 MiB -> 68 s,
/// ~0.1 MB/s floor). Bounds dribbling peers that reset SO_RCVTIMEO/SO_SNDTIMEO
/// and would otherwise pin fill claims or all 16 server inflight slots.
const body_deadline_base_ms: i64 = 60_000;
const body_deadline_per_mib_ms: i64 = 1_000;

/// Computes body deadline instant from `want_len` using saturating arithmetic.
fn bodyDeadlineFor(io: std.Io, want_len: u64) i64 {
    // Saturate before `@intCast`: `want_len` comes from peer Content-Length or
    // origin stat (unbounded sparse files > 8 EiB must not overflow/wrap).
    const mibs: i64 = @intCast(@min(@divFloor(want_len, 1024 * 1024), @as(u64, std.math.maxInt(i64))));
    return sys.monoMs(io) +| body_deadline_base_ms +| (mibs *| body_deadline_per_mib_ms);
}

/// Clamps socket recv (`recv=true`) or send timeout to the remaining
/// `deadline_ms` budget; returns false if expired (saturating subtraction
/// avoids negative wrap). Shared by all head/body loops; `finishBodyLen`
/// restores `sock_timeout_ms` after head.
fn armTimeout(io: std.Io, fd: c_int, deadline_ms: i64, recv: bool) bool {
    const remain_ms = deadline_ms -| sys.monoMs(io);
    if (remain_ms <= 0) return false;
    if (remain_ms < sock_timeout_ms) {
        if (recv) sys.setSockRcvTimeout(fd, @intCast(remain_ms)) else sys.setSockSndTimeout(fd, @intCast(remain_ms));
    }
    return true;
}

/// Max peer-declared Content-Length allocated by `readFlexBodyAlloc`
/// (bypassed when caller supplies `out`, whose length is checked instead).
const max_alloc_body_bytes: usize = 512 * 1024 * 1024;

/// Max `/have` bitmap bytes (16 MiB = 2^27 pieces = 1 PiB at 8 MiB pieces);
/// prevents huge per-probe allocations pinned in `have_cache`.
const max_have_body_bytes: usize = 16 * 1024 * 1024;

fn readHeadFull(io: std.Io, fd: c_int, buf: []u8, out_head_len: *usize, out_total_read: *usize) !void {
    return readHeadFullDeadline(io, fd, buf, out_head_len, out_total_read, sys.monoMs(io) +| head_deadline_ms);
}

fn readHeadFullDeadline(io: std.Io, fd: c_int, buf: []u8, out_head_len: *usize, out_total_read: *usize, deadline_ms: i64) !void {
    var n: usize = 0;
    while (n < buf.len) {
        if (!armTimeout(io, fd, deadline_ms, true)) return error.HeadTimeout;
        const r = sys.readOnce(fd, buf[n..]) catch {
            if (deadline_ms -| sys.monoMs(io) <= 0) return error.HeadTimeout;
            return error.Head;
        };
        if (r == 0) {
            if (deadline_ms -| sys.monoMs(io) <= 0) return error.HeadTimeout;
            return error.Head;
        }
        const old_n = n;
        n += r;
        const search_start = if (old_n >= 3) old_n - 3 else 0;
        if (std.mem.findScalar(u8, buf[search_start..n], '\n') != null) {
            if (std.mem.find(u8, buf[search_start..n], "\r\n\r\n")) |idx| {
                out_head_len.* = search_start + idx + 4;
                out_total_read.* = n;
                return;
            }
        }
    }
    return error.HeadTooBig;
}

/// Formats peer as "IP:port" for security logs; falls back to "unknown".
fn peerAddrText(peer: c.struct_sockaddr_in, buf: []u8) []const u8 {
    var ip_buf: [c.INET_ADDRSTRLEN]u8 = undefined;
    const ip = sys.dottedQuad(&ip_buf, peer.sin_addr.s_addr) orelse return "unknown";
    return std.mem.print(buf, "{s}:{d}", .{
        ip,
        std.mem.bigToNative(u16, peer.sin_port),
    }) catch "unknown";
}

/// Bounded pre-reply drain for requests declaring a body so close() sends FIN
/// rather than RST (preserving 401/405/404 replies). Normal GETs have no body.
const drain_body_cap_bytes: usize = 64 * 1024;
const drain_deadline_ms: i64 = 10_000;

/// Chunk size for user-space body sends (`/have` and `/data` sendfile fallback).
const send_chunk_bytes: usize = 4 * 1024 * 1024;

fn drainDeclaredBody(io: std.Io, fd: c_int, cl: ?[]const u8, head_len: usize, total_read: usize) void {
    const cl_s = cl orelse return;
    const want = proto.parseU64Fast(cl_s) orelse return;
    var left: u64 = @min(want, drain_body_cap_bytes);
    // Discount pipelined body bytes already read into `head_buf` by `readHeadFull`.
    left -|= total_read -| head_len;
    if (left == 0) return;
    const deadline_ms = sys.monoMs(io) +| drain_deadline_ms;
    var buf: [4096]u8 = undefined;
    while (left > 0) {
        if (!armTimeout(io, fd, deadline_ms, true)) return;
        const take: usize = @intCast(@min(left, @as(u64, buf.len)));
        const n = sys.readOnce(fd, buf[0..take]) catch return;
        if (n == 0) return;
        left -= n;
    }
}

fn handleConn(self: *Server, fd: c_int, peer: c.struct_sockaddr_in) void {
    defer {
        _ = self.http_inflight.fetchSub(1, .release);
        sys.close(fd);
    }
    sys.setTcpNoDelay(fd);
    sys.setSockBuffers(fd, sock_buf_bytes);
    // Arm SO_SNDTIMEO once; `readHeadFull` arms SO_RCVTIMEO (2 syscalls vs 4).
    sys.setSockSndTimeout(fd, sock_timeout_ms);
    // Sized to `max_head_bytes` so worst-case encoded rel + `max_psk_bytes` fits.
    var head_buf: [max_head_bytes]u8 = undefined;
    var n: usize = 0;
    var total_read: usize = 0;
    readHeadFull(self.io, fd, &head_buf, &n, &total_read) catch {
        // Unroutable/timed-out/oversized heads: count silently (no log-flood lever).
        countMalformed(self);
        return;
    };
    const head = head_buf[0..n];
    const line_end = std.mem.find(u8, head, "\r\n") orelse {
        countMalformed(self);
        return;
    };
    const line = head[0..line_end];
    var it = std.mem.splitScalar(u8, line, ' ');
    const method = it.next() orelse {
        countMalformed(self);
        return;
    };
    // Targetless request lines ("HELP\r\n") count as malformed scanner noise.
    const target = it.next() orelse {
        countMalformed(self);
        return;
    };
    // Single-pass header scan; drain any declared body pre-auth so replies survive close.
    const auth_h, const range_h, const cl_h = proto.headerGet3(head, "Authorization", "Range", "Content-Length");
    drainDeclaredBody(self.io, fd, cl_h, n, total_read);
    const auth = auth_h orelse "";
    if (!proto.bearerOkDigest(auth, self.pskDigest())) {
        // Auth before method gate (hides allowed verbs from unauthed callers);
        // exact count in `http_unauthorized`, journal capped to 1/auth_warn_min_gap_ms.
        _ = self.store.stats.http_unauthorized.fetchAdd(1, .monotonic);
        if (claimAuthWarn(self, sys.monoMs(self.io))) {
            var abuf: [64]u8 = undefined;
            std.log.warn("peer http: rejected unauthorized request from {s}", .{peerAddrText(peer, &abuf)});
        }
        // RFC 9110 §15.5.2: 401 must include WWW-Authenticate challenge.
        reply(self, fd, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    if (!std.mem.eql(u8, method, "GET")) {
        _ = self.store.stats.http_405.fetchAdd(1, .monotonic);
        if (claimMethodWarn(self, sys.monoMs(self.io))) {
            var abuf: [64]u8 = undefined;
            // Sanitize attacker-controlled method token via `displayName`.
            std.log.warn("peer http: rejected unsupported {s} from {s}", .{ proto.displayName(method), peerAddrText(peer, &abuf) });
        }
        // RFC 9110 §15.5.5: 405 must include Allow header.
        reply(self, fd, "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    const version = it.next() orelse "";
    if (target.len == 0) {
        replyStatus(self, fd, "400 Bad Request");
        return;
    }
    if (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) {
        replyStatus(self, fd, "400 Bad Request");
        return;
    }
    if (it.next() != null) {
        replyStatus(self, fd, "400 Bad Request");
        return;
    }
    if (cl_h) |length| {
        if (proto.parseU64Fast(length) == null) {
            replyStatus(self, fd, "400 Bad Request");
            return;
        }
    }
    const path = proto.pathOnly(target);
    if (std.mem.eql(u8, path, "/ping")) {
        // Liveness probe; untimed so health polls do not inflate `http_nanos`/`http_ok`.
        reply(self, fd, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return;
    }
    // Route before query validation so unknown paths always answer 404.
    const routed = std.mem.eql(u8, path, "/have") or std.mem.eql(u8, path, "/data");
    if (!routed) {
        replyStatus(self, fd, "404 Not Found");
        return;
    }
    var rel_buf: [max_rel_bytes]u8 = undefined;
    const rel = decodePath(target, &rel_buf) catch {
        replyStatus(self, fd, "400 Bad Request");
        return;
    };
    // Reject traversal, absolute paths, empty segments, and control bytes.
    if (!proto.relOk(rel)) {
        replyStatus(self, fd, "400 Bad Request");
        return;
    }
    // Hide `.cluster` control plane with 404 (matches FUSE ENOENT).
    if (proto.relIsCluster(rel)) {
        replyStatus(self, fd, "404 Not Found");
        return;
    }
    // Time only served data-plane replies (excludes pre-route rejects and `/ping`).
    if (std.mem.eql(u8, path, "/have")) {
        const t0 = sys.monoNs(self.io);
        defer noteCompleted(self, t0);
        serveHave(self, fd, rel);
        return;
    }
    const rh = range_h orelse {
        replyStatus(self, fd, "400 Bad Request");
        return;
    };
    const rg = proto.parseRange(rh) orelse {
        replyStatus(self, fd, "400 Bad Request");
        return;
    };
    const t0 = sys.monoNs(self.io);
    defer noteCompleted(self, t0);
    serveData(self, fd, rel, rg);
}

/// Charge one served data-plane reply to the latency sum and the completed
/// counter. `start_ns` is read at the arming site, not here.
fn noteCompleted(self: *Server, start_ns: i128) void {
    _ = self.store.stats.http_nanos.fetchAdd(@intCast(@max(sys.monoNs(self.io) - start_ns, 0)), .monotonic);
    _ = self.store.stats.http_completed.fetchAdd(1, .monotonic);
}

/// Count one head that never became a routable request. Scanners get silence;
/// the counter keeps a probe storm visible in status.json.
fn countMalformed(self: *Server) void {
    _ = self.store.stats.http_malformed.fetchAdd(1, .monotonic);
}

fn decodePath(target: []const u8, out: []u8) ![]u8 {
    const q = proto.queryGet(target, "path") orelse return error.NoPath;
    return proto.urlDecode(out, q);
}

const OriginReg = struct {
    size: u64,
    id: store_mod.OriginId,
};

/// Origin size + identity of regular file `rel`, or null after sending error
/// reply (404 for non-regular/missing, 400 for ENAMETOOLONG, 502 for origin error).
/// Shared by `/have` and `/data`; identity detects same-size rewrites.
fn originRegular(self: *Server, fd: c_int, rel: []const u8) ?OriginReg {
    var st: c.struct_stat = undefined;
    const rc = self.store.statOrigin(rel, &st);
    if (rc != 0) {
        replyOriginStat(self, fd, rel, rc);
        return null;
    }
    // Non-regular files (e.g. directories) are 404 misses, not 502 origin errors.
    if ((st.st_mode & c.S_IFMT) != c.S_IFREG) {
        replyStatus(self, fd, "404 Not Found");
        return null;
    }
    const size = sys.sizeFromStat(st.st_size) orelse {
        std.log.warn("origin size unusable for {s}; replying 502", .{rel});
        replyStatus(self, fd, "502 Bad Gateway");
        return null;
    };
    return .{ .size = size, .id = store_mod.OriginId.fromStat(st) };
}

/// Live cache entry for `rel` tied to a pre-stat `WriteBase`, or `.raced` if
/// a concurrent local write/truncate/unlink/rename invalidated the stat sample,
/// or `.failed` after sending a 500 reply.
fn cacheEntryGuarded(
    self: *Server,
    fd: c_int,
    base: store_mod.Store.WriteBase,
    rel: []const u8,
    orig: OriginReg,
) union(enum) { entry: *store_mod.Store.Cached, raced, failed } {
    const res = self.store.getIdentifiedGuarded(base, rel, orig.size, orig.id, sys.monoSec(self.io)) catch |err| {
        // Log server-side reason; peer only sees 500.
        std.log.warn("cache entry open failed for {s} ({t}); replying 500", .{ rel, err });
        replyStatus(self, fd, "500 Internal Server Error");
        return .failed;
    };
    return switch (res) {
        .entry => |f| .{ .entry = f },
        .raced => .raced,
    };
}

fn serveHave(self: *Server, fd: c_int, rel: []const u8) void {
    const file: *store_mod.Store.Cached = blk: {
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            const base = self.store.snapshotWriteBase(rel);
            defer if (base.file) |bf| self.store.releaseFile(bf);
            const orig = originRegular(self, fd, rel) orelse return;
            // Refuse bitmaps past `max_have_body_bytes` before opening a cache entry.
            const nbits = piece.count(orig.size, self.store.piece_size);
            if (piece.Bitfield.bytesLen(nbits) > max_have_body_bytes) {
                std.log.warn("have bitmap for {s} exceeds {d} bytes; replying 500", .{ rel, max_have_body_bytes });
                replyStatus(self, fd, "500 Internal Server Error");
                return;
            }
            switch (cacheEntryGuarded(self, fd, base, rel, orig)) {
                .entry => |f| break :blk f,
                .failed => return,
                .raced => {
                    if (attempt + 1 < store_mod.Store.raced_attempts_max) continue;
                    std.log.warn("have entry raced concurrent mutation for {s}; replying 500", .{rel});
                    replyStatus(self, fd, "500 Internal Server Error");
                    return;
                },
            }
        }
    };
    defer self.store.releaseFile(file);
    // Snapshot bits under `file.mu` and write outside it so a stalled socket
    // never blocks local ops. 16 KiB stack covers <= 1 TiB at 8 MiB pieces.
    var stack: [16 * 1024]u8 = undefined;
    var heap: []u8 = &.{};
    defer if (heap.len != 0) self.gpa.free(heap);
    const snap_opt: ?[]const u8 = blk: {
        file.mu.lockUncancelable(self.io);
        defer file.mu.unlock(self.io);
        const bits = file.bits.bytes;
        if (bits.len <= stack.len) {
            @memcpy(stack[0..bits.len], bits);
            break :blk stack[0..bits.len];
        }
        const dup = self.gpa.dupe(u8, bits) catch break :blk null;
        heap = dup;
        break :blk dup;
    };
    const snap = snap_opt orelse {
        std.log.warn("have bits snapshot failed for {s}; replying 500", .{rel});
        replyStatus(self, fd, "500 Internal Server Error");
        return;
    };
    var hdr: [192]u8 = undefined;
    const h = std.mem.print(&hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Piece-Size: {d}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{ self.store.piece_size, snap.len }) catch {
        std.log.warn("have header format failed for {s}; replying 500", .{rel});
        replyStatus(self, fd, "500 Internal Server Error");
        return;
    };
    var sent_complete = false;
    defer if (!sent_complete) {
        _ = self.store.stats.http_send_err.fetchAdd(1, .monotonic);
    };
    const hw = sys.writeAll(fd, h);
    if (hw < 0) {
        std.log.warn("have header send failed for {s} (errno {d}); dropping peer transfer", .{ rel, -hw });
        return;
    }
    // Count once 200 header is sent (before body, avoiding client-read races).
    _ = self.store.stats.http_ok.fetchAdd(1, .monotonic);
    _ = self.store.stats.bytes_to_peer.fetchAdd(snap.len, .monotonic);
    // Whole-body send budget (see `bodyDeadlineFor`) bounds trickling receivers.
    const deadline_ms = bodyDeadlineFor(self.io, snap.len);
    var done: usize = 0;
    while (done < snap.len) {
        if (!armTimeout(self.io, fd, deadline_ms, false)) {
            std.log.warn("have send budget expired for {s} at {d}/{d} bytes; dropping peer transfer", .{ rel, done, snap.len });
            return;
        }
        const take = @min(snap.len - done, send_chunk_bytes);
        const put = sys.writeAll(fd, snap[done..][0..take]);
        if (put < 0) {
            // 200 header is already sent; log sender-side error and drop socket.
            std.log.warn("have bits send failed for {s} (errno {d}); dropping peer transfer", .{ rel, -put });
            return;
        }
        done += take;
    }
    sent_complete = true;
}

/// Per-`/data`-response scratch: lazily claims one pooled piece buffer on cold
/// hydration, caches `cfd` between `verifyRange` and `streamRange`, and tracks
/// freshly admitted pieces so `verifyRange` skips re-hashing them under `beginXfer`.
const RangeScratch = struct {
    store: *store_mod.Store,
    hbuf: ?store_mod.Store.HydrateBuf = null,
    /// Cache fd opened in `verifyRange` and reused by `streamRange` under `beginXfer`.
    cfd: c_int = -1,
    fresh_base: u32 = 0,
    fresh_mask: u64 = 0,
    /// Contiguous fresh run `[fresh_run_start, fresh_run_end)` (`u64` avoids
    /// `maxInt(u32)` overflow), extending beyond `fresh_mask`'s 64-piece window.
    fresh_run_start: u32 = 0,
    fresh_run_end: u64 = 0,

    fn get(self: *RangeScratch) ?[]u8 {
        if (self.hbuf == null) self.hbuf = self.store.claimHydrateBuf() orelse return null;
        return self.hbuf.?.bytes;
    }

    fn markFresh(self: *RangeScratch, pi: u32) void {
        if (self.fresh_mask == 0) self.fresh_base = pi;
        if (pi >= self.fresh_base) {
            const delta = pi - self.fresh_base;
            if (delta < 64) self.fresh_mask |= (@as(u64, 1) << @intCast(delta));
        }
        const pi_u64: u64 = pi;
        if (self.fresh_run_end == self.fresh_run_start) {
            self.fresh_run_start = pi;
            self.fresh_run_end = pi_u64 + 1;
        } else if (pi_u64 == self.fresh_run_end) {
            self.fresh_run_end = pi_u64 + 1;
        } else if (self.fresh_run_end <= @as(u64, self.fresh_base) + 64) {
            // Prior run is covered by `fresh_mask`; track the new contiguous run.
            self.fresh_run_start = pi;
            self.fresh_run_end = pi_u64 + 1;
        }
    }

    fn isFresh(self: *const RangeScratch, pi: u32) bool {
        if (pi >= self.fresh_run_start and @as(u64, pi) < self.fresh_run_end) return true;
        if (self.fresh_mask == 0 or pi < self.fresh_base) return false;
        const delta = pi - self.fresh_base;
        if (delta >= 64) return false;
        return (self.fresh_mask & (@as(u64, 1) << @intCast(delta))) != 0;
    }

    fn deinit(self: *RangeScratch) void {
        if (self.hbuf) |hb| hb.release();
    }
};

/// Hydrates all missing pieces in `span` before streaming (lazy single buffer
/// in `scratch`; zero alloc if warm). Sends error reply and returns false on failure.
fn hydrateRange(self: *Server, fd: c_int, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64, scratch: *RangeScratch) bool {
    const cov = piece.cover(span, file_size, self.store.piece_size);
    if (cov.start >= cov.end) return true;
    // Caller (`serveData`) holds `xfer`: stamp + verify geometry/bits in one pass.
    switch (self.store.touchRangeMatches(file, span, file_size, sys.monoSec(self.io))) {
        .filled => return true,
        .mismatch => {
            std.log.warn("piece range geometry changed mid-transfer for {s}; replying 500", .{file.rel});
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        },
        .missing => {},
    }
    const piece_size = self.store.piece_size;
    // Reuse one lazy origin fd across all missing pieces in `span`.
    var origin_fd: c_int = -c.EIO;
    var origin_opened = false;
    defer if (origin_opened and origin_fd >= 0) sys.close(origin_fd);
    var pi = cov.start;
    while (pi < cov.end) : (pi += 1) {
        const want_len = piece.len(file_size, pi, piece_size);
        switch (self.store.pieceReady(file, pi, want_len)) {
            .filled => continue,
            .mismatch => {
                std.log.warn("piece geometry changed mid-transfer for {s} piece {d}; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            },
            .missing => {},
        }
        // Claim buffer before `beginFill` so alloc failure never strands a fill claim.
        const buf = scratch.get() orelse {
            std.log.warn("hydration buffer alloc failed for {s} piece {d}; replying 500", .{ file.rel, pi });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        };
        if (!origin_opened) {
            origin_fd = self.store.originOpenRead(file.rel);
            origin_opened = true;
        }
        // Sample recency separately at claim and completion (matches FUSE path).
        const cl = self.store.beginFill(file, pi, sys.monoSec(self.io)) catch |err| {
            std.log.warn("fill claim failed for {s} piece {d} ({t}); replying 500", .{ file.rel, pi, err });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        };
        var is_marked = false;
        switch (cl) {
            // Concurrent filler finished: revalidate geometry and bit under `file.mu`.
            .filled => is_marked = self.store.pieceReady(file, pi, want_len) == .filled,
            // Entry forgotten or shrunk past piece: reply 500, never stream hole zeros.
            .raced => {
                std.log.warn("piece fill raced forget/shrink for {s} piece {d}; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            },
            .len => |ln| {
                // Mid-piece shrink changed length vs advertised `file_size`: abort with 500.
                if (ln != want_len) {
                    self.store.abortFill(file, pi, sys.monoSec(self.io));
                    std.log.warn("piece length shrank mid-transfer for {s} piece {d} ({d} != {d}); replying 500", .{ file.rel, pi, ln, want_len });
                    replyStatus(self, fd, "500 Internal Server Error");
                    return false;
                }
                // Mirror FUSE `hydratePiece` origin fill accounting.
                const fill_t0 = sys.monoNs(self.io);
                const got = self.store.originPreadFd(file.rel, origin_fd, buf[0..ln], piece.offset(pi, piece_size));
                if (got == @as(isize, @intCast(ln))) {
                    // Origin is trust root: record BLAKE3 digest at admission.
                    var h: [piece.digest_len]u8 = undefined;
                    piece.digest(buf[0..ln], &h);
                    const w = self.store.completeFillMarked(file, pi, buf[0..ln], h, sys.monoSec(self.io), &is_marked);
                    if (w != 0) {
                        // Cache write refused (full/failing disk): reply 500, not 404.
                        _ = self.store.stats.fill_err_cache.fetchAdd(1, .monotonic);
                        std.log.warn("cache write failed for {s} piece {d} (errno {d}); replying 500", .{ file.rel, pi, -w });
                        replyStatus(self, fd, "500 Internal Server Error");
                        return false;
                    }
                    const fill_dt: u64 = @intCast(@max(sys.monoNs(self.io) - fill_t0, 0));
                    _ = self.store.stats.fills_origin.fetchAdd(1, .monotonic);
                    _ = self.store.stats.bytes_from_origin.fetchAdd(ln, .monotonic);
                    _ = self.store.stats.fill_origin_nanos.fetchAdd(fill_dt, .monotonic);
                    scratch.markFresh(pi);
                } else {
                    self.store.abortFill(file, pi, sys.monoSec(self.io));
                    // Origin read failed/short after stat succeeded: count and reply 502 (not 404).
                    _ = self.store.stats.fill_err_origin.fetchAdd(1, .monotonic);
                    if (got < 0)
                        std.log.warn("origin pread failed for {s} piece {d} (errno {d}); replying 502", .{ file.rel, pi, -got })
                    else
                        std.log.warn("origin pread short for {s} piece {d} ({d}/{d} bytes); replying 502", .{ file.rel, pi, got, ln });
                    replyStatus(self, fd, "502 Bad Gateway");
                    return false;
                }
            },
        }
        if (!is_marked) {
            // Skipped claim (write-gen mismatch/forget): reply 500, not 404.
            std.log.warn("piece unmarked after fill for {s} piece {d}; replying 500", .{ file.rel, pi });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        }
    }
    return true;
}

/// Streams `span` via piece-sized kernel `sendfile` (or bounded user-space
/// fallback) under caller's `xfer` guard. Piece-sized chunking re-checks
/// `deadline_ms` via `armTimeout` between chunks so trickling receivers
/// cannot pin a handler past budget. 206 header is already sent; errors drop
/// the connection.
fn streamRange(self: *Server, fd: c_int, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64, pre_cfd: c_int, deadline_ms: i64) void {
    var sent_complete = false;
    defer if (!sent_complete) {
        _ = self.store.stats.http_send_err.fetchAdd(1, .monotonic);
    };
    // Only sendfile cached ranges covered by bitfield; untracked ranges read
    // origin directly (uses advertised `file_size`, not unlocked `file.size`).
    const start = span.off;
    const want = span.len;
    const cache_ok = piece.rangeTracked(span, file_size, self.store.piece_size);
    const cfd: c_int = if (!cache_ok) -1 else if (pre_cfd >= 0) pre_cfd else self.store.openCache(file);
    // Single `monoSec` sample for recency stamps; `armTimeout` keeps per-chunk clock checks.
    const now_sec = sys.monoSec(self.io);
    if (cfd >= 0) {
        var done: u64 = 0;
        while (done < want) {
            if (!armTimeout(self.io, fd, deadline_ms, false)) {
                std.log.warn("range send budget expired for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, start + done, done, want });
                return;
            }
            file.touch(now_sec);
            const take: usize = @intCast(@min(want - done, @as(u64, self.store.piece_size)));
            const sent = sys.sendfileAll(fd, cfd, start + done, take);
            if (sent != @as(isize, @intCast(take))) {
                // Bytes already sent: drop connection (no resend); first-chunk failure falls back.
                if (sent > 0 or done > 0) {
                    // Log sender-side cause (negative = errno, e.g. EAGAIN timeout).
                    if (sent < 0)
                        std.log.warn("sendfile failed for {s} at offset {d} (errno {d}); dropping peer transfer", .{ file.rel, start + done, -sent })
                    else
                        std.log.warn("sendfile short send for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, start + done, sent, take });
                    return;
                }
                break;
            }
            done += take;
        }
        if (done == want) {
            sent_complete = true;
            return;
        }
    }

    const buf = self.gpa.alloc(u8, @min(want, send_chunk_bytes)) catch {
        // 206 header already sent; log cause and drop connection.
        std.log.warn("range stream buffer alloc failed for {s}; dropping connection", .{file.rel});
        return;
    };
    defer self.gpa.free(buf);
    var off = start;
    var remaining = want;
    while (remaining > 0) {
        if (!armTimeout(self.io, fd, deadline_ms, false)) {
            std.log.warn("range send budget expired for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, off, want - remaining, want });
            return;
        }
        const take = @min(remaining, buf.len);
        const n = if (cache_ok)
            self.store.readServedClaimed(file, buf[0..take], off, now_sec, null)
        else
            self.store.originPread(file.rel, buf[0..take], off);
        if (n < 0 or @as(u64, @intCast(n)) != take) {
            // Log sender-side read error (negative = errno) and drop connection.
            if (n < 0)
                std.log.warn("cache read failed for {s} at offset {d} (errno {d}); dropping peer transfer", .{ file.rel, off, -n })
            else
                std.log.warn("cache short read for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, off, n, take });
            return;
        }
        const w = sys.writeAll(fd, buf[0..take]);
        if (w < 0) {
            // Log sender-side write errno and drop connection.
            std.log.warn("peer send failed for {s} at offset {d} (errno {d}); dropping peer transfer", .{ file.rel, off, -w });
            return;
        }
        off += take;
        remaining -= take;
    }
    sent_complete = true;
}

/// Pre-206 at-rest integrity check: rehashes every covered piece with a trusted
/// digest (streamed in 64 KiB stack chunks). On mismatch, generation-checked
/// heals the mark, bumps `serve_verify_fail`, and replies 500. Unhashed legacy
/// pieces stream as before.
fn verifyRange(self: *Server, fd: c_int, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64, scratch: *RangeScratch) bool {
    const cov = piece.cover(span, file_size, self.store.piece_size);
    if (cov.start >= cov.end) return true;
    const piece_size = self.store.piece_size;
    // Single `monoMs` sample for manifest-retry checks across the range.
    const now_ms = sys.monoMs(self.io);
    // 64 KiB stack chunk avoids piece-sized heap allocs on warm serves (`beginXfer` held).
    var chunk: [64 * 1024]u8 = undefined;
    var cfd: c_int = scratch.cfd;
    var pi = cov.start;
    while (pi < cov.end) : (pi += 1) {
        // Freshly hydrated under this `beginXfer`: already hashed at admission.
        if (scratch.isFresh(pi)) continue;
        // `verifyExpect` validates geometry/bit unlocked of `file.mu` across manifest
        // I/O and returns `writes`/`heal_gen` for generation-checked `healPieceIfGen`.
        const ln = piece.len(file_size, pi, piece_size);
        if (ln == 0) continue;
        const exp = switch (self.store.verifyExpect(file, pi, ln, now_ms)) {
            .unhashed_ready => continue,
            .not_ready => {
                std.log.warn("piece {s} {d} changed mid-transfer; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            },
            .hash => |h_exp| h_exp,
        };
        if (cfd < 0) {
            cfd = self.store.openCache(file);
            if (cfd < 0) {
                std.log.warn("verify read failed for {s} piece {d}; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            }
            scratch.cfd = cfd;
            file.touch(sys.monoSec(self.io));
        }
        var hasher = std.crypto.hash.Blake3.init(.{});
        var off = piece.offset(pi, piece_size);
        var rem: usize = ln;
        while (rem > 0) {
            const take = @min(rem, chunk.len);
            const n = sys.preadAll(cfd, chunk[0..take], off);
            if (n < 0 or @as(usize, @intCast(n)) != take) {
                std.log.warn("verify read failed for {s} piece {d}; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            }
            hasher.update(chunk[0..take]);
            off += take;
            rem -= take;
        }
        var h: [piece.digest_len]u8 = undefined;
        hasher.final(&h);
        if (!piece.digestEql(&h, &exp.digest)) {
            // Heal only if generation/geometry still match (`writes`/`heal_gen`/`ln`),
            // avoiding false corruption heals on concurrent rewrites or refills.
            if (!self.store.healPieceIfGen(file, pi, exp.writes, exp.heal_gen, ln)) {
                std.log.warn("piece {s} {d} changed mid-transfer; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            }
            _ = self.store.stats.serve_verify_fail.fetchAdd(1, .monotonic);
            std.log.warn("piece {s} {d} failed at-rest verification; refusing to serve and healing", .{ file.rel, pi });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        }
    }
    return true;
}

fn serveData(self: *Server, fd: c_int, rel: []const u8, rg: proto.Range) void {
    const opened: struct { size: u64, rg_end: u64, file: *store_mod.Store.Cached } = blk: {
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            const base = self.store.snapshotWriteBase(rel);
            defer if (base.file) |bf| self.store.releaseFile(bf);
            const orig = originRegular(self, fd, rel) orelse return;
            const size = orig.size;
            if (rg.start >= size or rg.end < rg.start) {
                // RFC 9110 §15.5.17/§14.4: 416 includes complete length `bytes */N`.
                var rbuf: [128]u8 = undefined;
                const r = std.mem.print(&rbuf, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{size}) catch {
                    replyStatus(self, fd, "416 Range Not Satisfiable");
                    return;
                };
                reply(self, fd, r);
                return;
            }
            // RFC 9110: clamp end past EOF to `size - 1`.
            const rg_end = @min(rg.end, size - 1);
            switch (cacheEntryGuarded(self, fd, base, rel, orig)) {
                .entry => |f| break :blk .{ .size = size, .rg_end = rg_end, .file = f },
                .failed => return,
                .raced => {
                    if (attempt + 1 < store_mod.Store.raced_attempts_max) continue;
                    std.log.warn("data entry raced concurrent mutation for {s}; replying 500", .{rel});
                    replyStatus(self, fd, "500 Internal Server Error");
                    return;
                },
            }
        }
    };
    const size = opened.size;
    const rg_end = opened.rg_end;
    const file = opened.file;
    defer self.store.releaseFile(file);
    // Hold `xfer` across hydrate+verify+stream to block `punchPiece` and `copyIntoCache`.
    const xfer_ep = self.store.beginXferEpoch(file);
    defer self.store.endXferEpoch(file, xfer_ep);
    const want = rg_end -| rg.start +| 1;

    var scratch: RangeScratch = .{ .store = self.store };
    defer scratch.deinit();
    const span: piece.Span = .{ .off = rg.start, .len = want };
    // Untracked ranges past `piece.trackedEnd` bypass cache and stream from origin.
    if (piece.rangeTracked(span, size, self.store.piece_size)) {
        if (!hydrateRange(self, fd, file, span, size, &scratch)) return;
        // Verify at-rest cached pieces before sending 206 (`verifyRange` replies 500).
        if (!verifyRange(self, fd, file, span, size, &scratch)) return;
    }

    var hdr: [220]u8 = undefined;
    const h = std.mem.print(&hdr, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {d}-{d}/{d}\r\nContent-Type: application/octet-stream\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{
        rg.start, rg_end, size, want,
    }) catch {
        std.log.warn("data header format failed for {s}; replying 500", .{rel});
        replyStatus(self, fd, "500 Internal Server Error");
        return;
    };
    const hw = sys.writeAll(fd, h);
    if (hw < 0) {
        _ = self.store.stats.http_send_err.fetchAdd(1, .monotonic);
        std.log.warn("data header send failed for {s} (errno {d}); dropping peer transfer", .{ rel, -hw });
        return;
    }
    // Count once 206 header is sent (before body, avoiding client-read races).
    _ = self.store.stats.http_ok.fetchAdd(1, .monotonic);
    _ = self.store.stats.bytes_to_peer.fetchAdd(want, .monotonic);

    streamRange(self, fd, file, .{ .off = rg.start, .len = want }, size, scratch.cfd, bodyDeadlineFor(self.io, want));
}

fn reply(self: *Server, fd: c_int, s: []const u8) void {
    if (sys.writeAll(fd, s) < 0) {
        _ = self.store.stats.http_send_err.fetchAdd(1, .monotonic);
        std.log.warn("peer http: reply send failed (errno {d}); dropping connection", .{-sys.negErrno()});
    }
}

/// Empty-body error reply; 5xx bumps `http_5xx`, 400 bumps `http_malformed`.
fn replyStatus(self: *Server, fd: c_int, status: []const u8) void {
    if (status.len >= 3 and status[0] == '5')
        _ = self.store.stats.http_5xx.fetchAdd(1, .monotonic);
    if (std.mem.eql(u8, status, "400 Bad Request"))
        _ = self.store.stats.http_malformed.fetchAdd(1, .monotonic);
    var buf: [96]u8 = undefined;
    const res = std.mem.print(&buf, "HTTP/1.1 {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{status}) catch return;
    reply(self, fd, res);
}

/// Maps origin stat errno: ENOENT/ENOTDIR -> 404, ENAMETOOLONG -> 400 (client
/// input, not 5xx), other errnos -> 502 (upstream NFS/origin failure).
fn replyOriginStat(self: *Server, fd: c_int, rel: []const u8, rc: i32) void {
    if (rc == -c.ENOENT or rc == -c.ENOTDIR) {
        replyStatus(self, fd, "404 Not Found");
    } else if (rc == -c.ENAMETOOLONG) {
        replyStatus(self, fd, "400 Bad Request");
    } else {
        std.log.warn("origin stat failed for {s} (errno {d})", .{ rel, -rc });
        replyStatus(self, fd, "502 Bad Gateway");
    }
}

/// Fetches `/have` bitmap + `X-Piece-Size` (omitted -> 0 = unknown/assumed
/// aligned; explicit 0 or malformed -> `error.BadPieceSize`; 404 -> `error.PeerMiss`).
/// Returned `bits` is a fresh `gpa` allocation that caller must free.
fn fetchHave(gpa: std.mem.Allocator, io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8) !proto.HaveBits {
    const fd = try sendRequest(io, psk, ip, port, rel, null);
    defer sys.close(fd);
    var head_buf: [8192]u8 = undefined;
    var head_len: usize = 0;
    var total_read: usize = 0;
    try readHeadFull(io, fd, &head_buf, &head_len, &total_read);
    return haveFromHead(gpa, io, fd, &head_buf, head_len, total_read);
}

/// Parses a pre-read `/have` head (plus any pipelined body bytes) and reads
/// the remaining bitmap body. Seam for direct socketpair tests.
fn haveFromHead(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize) !proto.HaveBits {
    return haveFromHeadDeadline(gpa, io, fd, head_buf, head_len, total_read, null);
}

fn haveFromHeadDeadline(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize, deadline_ms: ?i64) !proto.HaveBits {
    const head = head_buf[0..head_len];
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    const status_line = head[0..status_end];
    // Unparsable status line returns `HttpStatus` (not `BadHttp`) to match callers/fuzz.
    const status = proto.httpStatusCode(status_line) orelse return error.HttpStatus;
    if (status != 200) {
        // 404 is a healthy peer miss (excluded from `probe_err`); other codes are errors.
        if (status == 404) return error.PeerMiss;
        return error.HttpStatus;
    }
    // Absent X-Piece-Size -> 0 (unknown); explicit 0 or invalid -> `BadPieceSize`.
    const ps_h, const cl_h = proto.headerGet2(head, "X-Piece-Size", "Content-Length");
    const piece_size: u32 = if (ps_h) |ps_str| blk: {
        const piece_size_n = proto.parseU64Fast(ps_str) orelse return error.BadPieceSize;
        const ps = std.math.cast(u32, piece_size_n) orelse return error.BadPieceSize;
        if (ps == 0) return error.BadPieceSize;
        break :blk ps;
    } else 0;
    // Cap `/have` body at `max_have_body_bytes` before allocation; absent CL -> 0.
    const cl_str = cl_h orelse "0";
    const declared = proto.parseU64Fast(cl_str) orelse return error.BadContentLength;
    if (declared > max_have_body_bytes) return error.BodyTooLarge;
    const want_len = std.math.cast(usize, declared) orelse return error.BadContentLength;
    const bits = try finishBodyLen(gpa, io, fd, head_buf, head_len, total_read, want_len, null, deadline_ms);
    return .{ .bits = bits, .piece_size = piece_size };
}

/// Dials and sends GET `/have` (or `/data` when `range` is set); returns the
/// connected fd. Shared by both routes for uniform encoding/auth/framing.
fn sendRequest(io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8, range: ?proto.Range) !c_int {
    var qbuf: [max_rel_bytes * 3]u8 = undefined;
    const enc = try proto.urlEncode(&qbuf, rel);
    var req: [max_head_bytes]u8 = undefined;
    const s = if (range) |rg|
        try std.mem.print(&req, "GET /data?path={s} HTTP/1.1\r\nHost: {s}:{d}\r\nAuthorization: Bearer {s}\r\nRange: bytes={d}-{d}\r\nConnection: close\r\n\r\n", .{
            enc, ip, port, psk, rg.start, rg.end,
        })
    else
        try std.mem.print(&req, "GET /have?path={s} HTTP/1.1\r\nHost: {s}:{d}\r\nAuthorization: Bearer {s}\r\nConnection: close\r\n\r\n", .{
            enc, ip, port, psk,
        });
    const fd = try dial(io, ip, port, null);
    errdefer sys.close(fd);
    if (sys.writeAll(fd, s) < 0) return error.Write;
    return fd;
}

/// Test-only allocating range fetch (handles EOF-clamped replies; production
/// uses `fetchRangeInto` with a fixed caller buffer).
fn fetchRange(gpa: std.mem.Allocator, io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8, start: u64, end: u64) ![]u8 {
    const fd = try sendRequest(io, psk, ip, port, rel, .{ .start = start, .end = end });
    defer sys.close(fd);
    return readRangeBodyAllocDeadline(gpa, io, fd, start, end, null, null);
}

/// Streams a `/data` range directly into `out` (length must match Content-Length;
/// avoids extra piece alloc/copy). `range` is inclusive.
fn fetchRangeInto(gpa: std.mem.Allocator, io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8, range: proto.Range, out: []u8) !void {
    const fd = try sendRequest(io, psk, ip, port, rel, range);
    defer sys.close(fd);
    _ = try readRangeBodyAllocDeadline(gpa, io, fd, range.start, range.end, out, null);
}

/// Validates 206 status, binds `Content-Range` to `[start, end]` (allowing EOF
/// clamp `r.end <= end`), and verifies `Content-Length` equals `r.end - r.start + 1`.
fn checkRangeReply(head: []const u8, start: u64, end: u64) !u64 {
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    const status_line = head[0..status_end];
    if (!proto.httpStatusIs(status_line, 206)) return error.HttpStatus;
    const cr_h, const cl_h = proto.headerGet2(head, "Content-Range", "Content-Length");
    const cr = cr_h orelse return error.MissingContentRange;
    const r = proto.parseContentRange(cr) orelse return error.BadContentRange;
    if (r.start != start or r.end < start or r.end > end) return error.RangeMismatch;
    // Absent Content-Length -> 0 (matches `finishBodyAlloc`). Checked `+ 1`
    // rejects full-u64 `[0, maxInt(u64)]` (length 2^64) instead of saturating.
    const cl_str = cl_h orelse "0";
    const cl = proto.parseU64Fast(cl_str) orelse return error.BadContentLength;
    const want = std.math.add(u64, r.end - r.start, 1) catch return error.LengthMismatch;
    if (cl != want) return error.LengthMismatch;
    return cl;
}

fn readRangeBodyAllocDeadline(gpa: std.mem.Allocator, io: std.Io, fd: c_int, start: u64, end: u64, out: ?[]u8, deadline_ms: ?i64) ![]u8 {
    var head_buf: [8192]u8 = undefined;
    var head_len: usize = 0;
    var total_read: usize = 0;
    const head_deadline = deadline_ms orelse (sys.monoMs(io) +| head_deadline_ms);
    try readHeadFullDeadline(io, fd, &head_buf, &head_len, &total_read, head_deadline);
    const cl = try checkRangeReply(head_buf[0..head_len], start, end);
    const want_len = std.math.cast(usize, cl) orelse return error.BadContentLength;
    return finishBodyLen(gpa, io, fd, &head_buf, head_len, total_read, want_len, out, deadline_ms);
}

/// Goodput ceiling (1 TB/s): faster samples (e.g. 1 ns clock tick -> ~1.7e16 B/s)
/// return 0 so they are ignored instead of poisoning the path EWMA.
const max_sample_bps: f64 = 1e12;

fn rangeBps(bytes: u64, dt_ns: i128) f64 {
    if (dt_ns <= 0) return 0;
    const sec = @as(f64, @floatFromInt(dt_ns)) / 1e9;
    const bps = @as(f64, @floatFromInt(bytes)) / sec;
    if (!std.math.isFinite(bps) or bps > max_sample_bps) return 0;
    return bps;
}

/// Parses IPv4 text and port into `sockaddr_in`.
fn sockaddrV4(ip: []const u8, port: u16, out: *c.struct_sockaddr_in) !void {
    out.* = std.mem.zeroes(c.struct_sockaddr_in);
    out.sin_family = c.AF_INET;
    out.sin_port = std.mem.nativeToBig(u16, port);
    var ipz: [64]u8 = undefined;
    const z = try sys.toZ(&ipz, ip);
    if (c.inet_pton(c.AF_INET, z, &out.sin_addr) != 1) return error.BadIp;
}

/// Remaining connect budget (ms): null -> `dial_timeout_ms`, live deadline ->
/// clamped remainder, expired -> 0 (refused before syscall).
fn dialBudgetMs(io: std.Io, deadline_ms: ?i64) u32 {
    const d = deadline_ms orelse return dial_timeout_ms;
    const remain_ms = d -| sys.monoMs(io);
    if (remain_ms <= 0) return 0;
    return @intCast(@min(remain_ms, @as(i64, dial_timeout_ms)));
}

fn dial(io: std.Io, ip: []const u8, port: u16, deadline_ms: ?i64) !c_int {
    var addr: c.struct_sockaddr_in = undefined;
    try sockaddrV4(ip, port, &addr);
    const budget_ms = dialBudgetMs(io, deadline_ms);
    if (budget_ms == 0) return error.ConnectTimeout;
    const fd = sys.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (fd < 0) return error.Socket;
    // Arm SO_SNDTIMEO for outbound request; `readHeadFull` arms SO_RCVTIMEO.
    sys.setSockSndTimeout(fd, budget_ms);
    sys.setTcpNoDelay(fd);
    sys.setSockBuffers(fd, sock_buf_bytes);
    // Bounded connect (SO_RCVTIMEO does not cover connect(2)).
    const rc = sys.connectIn(io, fd, &addr, budget_ms);
    if (rc != 0) {
        sys.close(fd);
        // Map ETIMEDOUT to `ConnectTimeout` so logs distinguish deadline vs refusal.
        return if (rc == -c.ETIMEDOUT) error.ConnectTimeout else error.Connect;
    }
    return fd;
}

fn readFlexBodyAlloc(gpa: std.mem.Allocator, io: std.Io, fd: c_int, out: ?[]u8) ![]u8 {
    return readFlexBodyAllocDeadline(gpa, io, fd, out, null);
}

fn readFlexBodyAllocDeadline(gpa: std.mem.Allocator, io: std.Io, fd: c_int, out: ?[]u8, deadline_ms: ?i64) ![]u8 {
    var head_buf: [8192]u8 = undefined;
    var head_len: usize = 0;
    var total_read: usize = 0;
    const head_deadline = deadline_ms orelse (sys.monoMs(io) +| head_deadline_ms);
    try readHeadFullDeadline(io, fd, &head_buf, &head_len, &total_read, head_deadline);
    return finishBodyAlloc(gpa, io, fd, &head_buf, head_len, total_read, out, deadline_ms);
}

/// Validates 200/206 status and Content-Length on a pre-read head, then reads
/// the body via `finishBodyLen`. Returns `out` (caller-owned) or a fresh `gpa`
/// slice (never aliases `head_buf`).
fn finishBodyAlloc(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize, out: ?[]u8, deadline_ms: ?i64) ![]u8 {
    const head = head_buf[0..head_len];
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    const status_line = head[0..status_end];
    // Null parse is a malformed status line: HttpStatus.
    const status = proto.httpStatusCode(status_line) orelse return error.HttpStatus;
    if (status != 200 and status != 206) return error.HttpStatus;

    const cl_str = proto.headerGet(head, "Content-Length") orelse "0";
    // Reject malformed/overflowing CL (strict 1*DIGIT; never coerce to 0); absent -> 0.
    const want_len_n = proto.parseU64Fast(cl_str) orelse return error.BadContentLength;
    const want_len = std.math.cast(usize, want_len_n) orelse return error.BadContentLength;
    return finishBodyLen(gpa, io, fd, head_buf, head_len, total_read, want_len, out, deadline_ms);
}

/// Streams `want_len` body bytes (lifting pipelined bytes from `head_buf`)
/// after status/CL validation. Shared by `finishBodyAlloc`, `haveFromHeadDeadline`,
/// and `readRangeBodyAllocDeadline`.
fn finishBodyLen(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize, want_len: usize, out: ?[]u8, deadline_ms: ?i64) ![]u8 {
    // Caller-supplied `out` must match `want_len` (checked even at 0) and
    // bypasses `max_alloc_body_bytes` (no allocation needed).
    if (out) |supplied| {
        if (supplied.len != want_len) return error.LengthMismatch;
        if (want_len == 0) return supplied[0..0];
    } else {
        // Cap untrusted peer Content-Length before heap allocation.
        if (want_len > max_alloc_body_bytes) return error.BodyTooLarge;
        if (want_len == 0) return try gpa.alloc(u8, 0);
    }
    // Now that the expected length is known, size the total budget to it.
    const deadline = deadline_ms orelse bodyDeadlineFor(io, want_len);

    const buf = out orelse try gpa.alloc(u8, want_len);
    errdefer if (out == null) gpa.free(buf);

    var got: usize = 0;
    if (total_read > head_len) {
        const extra = total_read - head_len;
        const take = @min(extra, want_len);
        @memcpy(buf[0..take], head_buf[head_len..][0..take]);
        got = take;
    }

    var rcv_restored = false;
    while (got < want_len) {
        const remain_ms = deadline -| sys.monoMs(io);
        if (remain_ms <= 0) return error.BodyTimeout;
        if (remain_ms < sock_timeout_ms) {
            sys.setSockRcvTimeout(fd, @intCast(remain_ms));
            rcv_restored = false;
        } else if (!rcv_restored) {
            // Restore steady-state timeout once when extra socket reads are needed.
            sys.setSockRcvTimeout(fd, sock_timeout_ms);
            rcv_restored = true;
        }
        const n = sys.readOnce(fd, buf[got..]) catch {
            if (deadline -| sys.monoMs(io) <= 0) return error.BodyTimeout;
            return error.Read;
        };
        if (n == 0) {
            if (deadline -| sys.monoMs(io) <= 0) return error.BodyTimeout;
            break;
        }
        got += n;
    }
    if (got != want_len) return error.ReadIncomplete;
    return buf;
}

const ProbeCtx = struct {
    gpa: std.mem.Allocator,
    psk: []const u8,
    rel: []const u8,
    idx: u32,
    local_piece_size: u32,
    paths: []const discover.Path,
    /// Per unique peer id: indexes into paths, ordered best-first by the
    /// lease priors (discover.pathScore over ewma/hops).
    groups: []const []const usize,
    /// Group indexes that still need a probe (the rest came from cache).
    todo: []const usize,
    /// Per group: null = no answer, else whether that node has piece idx.
    slots: []?bool,
    cat: *discover.Catalog,
    stats: *store_mod.Stats,
    /// Fill-start timestamp (`probeSlots`) shared by cache reads and `havePut` TTL writes.
    now_ms: i64,
    next: std.atomic.Value(u32) = .init(0),
};

/// Probes uncached peer groups best-first until one address answers (null on
/// failure, false on cached 404). Populates `have_cache` and counts non-404
/// probe failures in `probe_err`.
fn probeWorker(ctx: *ProbeCtx) void {
    while (true) {
        const t = ctx.next.fetchAdd(1, .monotonic);
        if (t >= ctx.todo.len) return;
        const gi = ctx.todo[t];
        for (ctx.groups[gi]) |pi| {
            const p = ctx.paths[pi];
            const rep = fetchHave(ctx.gpa, ctx.cat.io, ctx.psk, p.ip, p.port, ctx.rel) catch |err| {
                if (err == error.PeerMiss) {
                    // Healthy 404: cache empty bitmap and clear any prior probe-down state.
                    ctx.cat.havePut(ctx.rel, p.ip, p.port, &.{}, 0, ctx.now_ms);
                    if (ctx.cat.clearProbeDown(p.ip, p.port))
                        std.log.info("peer {s}:{d} /have probe recovered", .{ p.ip, p.port });
                    ctx.slots[gi] = false;
                    break;
                }
                _ = ctx.stats.probe_err.fetchAdd(1, .monotonic);
                // Edge-triggered outage warn; subsequent failures ride `probe_err`.
                if (ctx.cat.noteProbeDown(p.ip, p.port))
                    std.log.warn("peer {s}:{d} /have probe failed for {s}: {t}; fills fall back to origin", .{ p.ip, p.port, ctx.rel, err });
                continue;
            };
            // `havePut` copies bits, so this attempt's `defer` frees only it.
            defer ctx.gpa.free(rep.bits);
            if (rep.piece_size != 0 and rep.piece_size != ctx.local_piece_size) {
                // Grid mismatch is not an outage: warn once without dial-backoff suppression.
                _ = ctx.stats.probe_err.fetchAdd(1, .monotonic);
                if (ctx.cat.noteProbeMismatch(p.ip, p.port))
                    std.log.warn("peer {s}:{d} /have grid mismatch for {s}: {d}, expected {d}; trying next path", .{ p.ip, p.port, ctx.rel, rep.piece_size, ctx.local_piece_size });
                continue;
            }
            if (ctx.cat.clearProbeDown(p.ip, p.port))
                std.log.info("peer {s}:{d} /have probe recovered", .{ p.ip, p.port });
            ctx.cat.havePut(ctx.rel, p.ip, p.port, rep.bits, rep.piece_size, ctx.now_ms);
            ctx.slots[gi] = rep.hasPiece(ctx.idx, ctx.local_piece_size);
            break;
        }
    }
}

/// Populates `slots[]` (must start all-null): answers from `have_cache` via
/// in-place `haveHas`, suppresses backed-off groups, and concurrently probes
/// remaining groups best-first.
fn probeSlots(
    gpa: std.mem.Allocator,
    psk: []const u8,
    cat: *discover.Catalog,
    rel: []const u8,
    idx: u32,
    local_piece_size: u32,
    paths: []const discover.Path,
    groups: []const []const usize,
    slots: []?bool,
    stats: *store_mod.Stats,
) !void {
    var todo: std.ArrayList(usize) = .empty;
    defer todo.deinit(gpa);
    try todo.ensureTotalCapacity(gpa, groups.len);
    // One clock sample for cache checks and worker `havePut` TTL stamps.
    const now_ms = sys.monoMs(cat.io);
    for (groups, 0..) |g, gi| {
        var suppressed = g.len > 0;
        for (g) |pi| {
            const p = paths[pi];
            if (cat.haveHas(rel, p.ip, p.port, idx, local_piece_size, now_ms)) |has| {
                slots[gi] = has;
                break;
            }
            if (!cat.probeBackoffActive(p.ip, p.port, now_ms)) suppressed = false;
        }
        // All group addresses in probe backoff: answer false without dialing.
        if (slots[gi] == null and suppressed) slots[gi] = false;
        if (slots[gi] == null) try todo.append(gpa, gi);
    }
    if (todo.items.len == 0) return;

    var ctx = ProbeCtx{
        .gpa = gpa,
        .psk = psk,
        .rel = rel,
        .idx = idx,
        .local_piece_size = local_piece_size,
        .paths = paths,
        .groups = groups,
        .todo = todo.items,
        .slots = slots,
        .cat = cat,
        .stats = stats,
        .now_ms = now_ms,
    };
    // Cap fan-out at `Server.max_inflight`; run 1 worker inline, rest via
    // injected `std.Io.Group` (deterministic under simulated Io, pooled in prod).
    const nworkers = @min(todo.items.len, Server.max_inflight);
    var group: std.Io.Group = .init;
    for (0..nworkers -| 1) |_| group.async(cat.io, probeWorker, .{&ctx});
    probeWorker(&ctx);
    // Drain all tasks; none request cancelation.
    group.await(cat.io) catch |err| {
        std.log.warn("probe group await failed for {t}; probe results may be incomplete", .{err});
    };
}

/// Total order within a peer-id group: higher `pathScore(ewma_bps, hops, 0)`
/// first, tie-broken by `addrTieLess` (ip bytes, port) so `getifaddrs` lease
/// order never picks the probed NIC.
fn probeOrderLess(a: discover.Path, b: discover.Path) bool {
    const sa = discover.pathScore(a.ewma_bps, a.hops, 0);
    const sb = discover.pathScore(b.ewma_bps, b.hops, 0);
    if (sa != sb) return sa > sb;
    return discover.addrTieLess(a.ip, a.port, b.ip, b.port);
}

/// Groups `paths` indexes by peer id (each group sorted by `probeOrderLess`,
/// outer list sorted by peer id). Caller frees inner and outer slices with `gpa`.
fn groupPathsByPeerId(gpa: std.mem.Allocator, paths: []const discover.Path) ![][]usize {
    // Amortized append per peer id, then sort once by total order `probeOrderLess`.
    var groups: std.ArrayList(std.ArrayList(usize)) = .empty;
    errdefer {
        for (groups.items) |*g| g.deinit(gpa);
        groups.deinit(gpa);
    }
    var group_of: std.StringHashMapUnmanaged(usize) = .empty;
    defer group_of.deinit(gpa);
    for (paths, 0..) |p, pi| {
        const gop = try group_of.getOrPut(gpa, p.peer_id);
        if (!gop.found_existing) {
            var g: std.ArrayList(usize) = .empty;
            errdefer g.deinit(gpa);
            try g.append(gpa, pi);
            try groups.append(gpa, g);
            gop.value_ptr.* = groups.items.len - 1;
            continue;
        }
        try groups.items[gop.value_ptr.*].append(gpa, pi);
    }
    for (groups.items) |*g| {
        std.mem.sort(usize, g.items, paths, struct {
            fn lessThan(p: []const discover.Path, a: usize, b: usize) bool {
                return probeOrderLess(p[a], p[b]);
            }
        }.lessThan);
    }
    // Sort outer list by `peer_id` so probe order is independent of lease-walk order.
    std.mem.sort(std.ArrayList(usize), groups.items, paths, struct {
        fn lessThan(p: []const discover.Path, a: std.ArrayList(usize), b: std.ArrayList(usize)) bool {
            return std.mem.order(u8, p[a.items[0]].peer_id, p[b.items[0]].peer_id) == .lt;
        }
    }.lessThan);
    var out: [][]usize = try gpa.alloc([]usize, groups.items.len);
    errdefer gpa.free(out);
    for (groups.items, 0..) |*g, i| {
        out[i] = g.toOwnedSlice(gpa) catch |err| {
            for (out[0..i]) |done| gpa.free(done);
            return err;
        };
    }
    groups.deinit(gpa);
    return out;
}

/// Snapshots catalog and probes uncached peers (one best-first walk per peer id)
/// for piece `idx` on `local_piece_size`. Grid-mismatched peers get `have = false`.
/// Caller frees returned slice and each `cand.ip` with `gpa`.
fn probeCandidates(gpa: std.mem.Allocator, psk: []const u8, cat: *discover.Catalog, rel: []const u8, idx: u32, local_piece_size: u32, stats: *store_mod.Stats) ![]discover.PathCand {
    const paths = try cat.snapshot(gpa);
    defer discover.Catalog.freeSnapshot(gpa, paths);

    // Group by peer id: one probe per healthy multi-homed node, best-first
    // by fabric preference with fallback to secondary NICs on failure.
    const groups = try groupPathsByPeerId(gpa, paths);
    defer {
        for (groups) |g| gpa.free(g);
        gpa.free(groups);
    }
    // Map peer_id -> group slot (each group is non-empty).
    var group_of: std.StringHashMapUnmanaged(usize) = .empty;
    defer group_of.deinit(gpa);
    for (groups, 0..) |g, gi| {
        try group_of.put(gpa, paths[g[0]].peer_id, gi);
    }

    const slots = try gpa.alloc(?bool, groups.len);
    defer gpa.free(slots);
    @memset(slots, null);

    // Concurrent best-first probe per peer id (populates have_cache across TTL).
    try probeSlots(gpa, psk, cat, rel, idx, local_piece_size, paths, groups, slots, stats);

    var cands: std.ArrayList(discover.PathCand) = .empty;
    errdefer {
        for (cands.items) |cand| gpa.free(cand.ip);
        cands.deinit(gpa);
    }
    for (paths) |p| {
        const has = if (group_of.get(p.peer_id)) |gi| slots[gi] orelse false else false;
        const ip_copy = try gpa.dupe(u8, p.ip);
        errdefer gpa.free(ip_copy);
        try cands.append(gpa, .{
            .ip = ip_copy,
            .port = p.port,
            .ewma_bps = p.ewma_bps,
            .hops = p.hops,
            .inflight = p.inflight.load(.monotonic),
            .have = has,
        });
    }
    return cands.toOwnedSlice(gpa);
}

/// Fetches piece `idx` from the best `have` candidate with sequential fallback
/// (mutates `cands` on failure); `error.NoPeer` signals origin fallback.
fn fetchFromCands(
    gpa: std.mem.Allocator,
    psk: []const u8,
    cat: *discover.Catalog,
    rel: []const u8,
    idx: u32,
    piece_size: u32,
    out: []u8,
    cands: []discover.PathCand,
    stats: *store_mod.Stats,
) !void {
    var remaining = cands;
    while (discover.pickBest(remaining)) |bi| {
        const win = remaining[bi];
        _ = cat.inflight(win.ip, win.port, 1);
        const start = piece.offset(idx, piece_size);
        // Saturating end avoids underflow if a truncate race hands an empty `out`.
        const range: proto.Range = .{ .start = start, .end = start +| out.len -| 1 };
        const t0 = sys.monoNs(cat.io);
        // Stream the body straight into out: no piece-sized allocation or
        // copy on the fetch path.
        fetchRangeInto(gpa, cat.io, psk, win.ip, win.port, rel, range, out) catch |err| {
            // Edge-triggered outage warn + `fill_err_peer` (keeps benign NoPeer uncounted).
            if (cat.noteFetchDown(win.ip, win.port))
                std.log.warn("piece fetch failed on {s}:{d} for {s} piece {d}: {t}", .{ win.ip, win.port, rel, idx, err });
            _ = stats.fill_err_peer.fetchAdd(1, .monotonic);
            _ = cat.inflight(win.ip, win.port, -1);
            remaining[bi].have = false;
            continue;
        };
        const dt = sys.monoNs(cat.io) - t0;
        cat.finishFetch(win.ip, win.port, rangeBps(out.len, dt));
        if (cat.clearFetchDown(win.ip, win.port))
            std.log.info("peer {s}:{d} piece fetch recovered", .{ win.ip, win.port });
        return;
    }
    return error.NoPeer;
}

/// Max wait (ms) for another filler's shared probe walk before probing
/// independently (same fallback as `probe_inflight_cap` overflow).
const probe_wait_max_ms: i64 = 2_000;

/// Hydrates one piece from peers: probes best-first per peer id (coalesced on
/// cache miss), then fetches sequentially from best `have` path; `error.NoPeer`
/// falls back to origin.
pub fn fillFromPeers(
    gpa: std.mem.Allocator,
    psk: []const u8,
    cat: *discover.Catalog,
    rel: []const u8,
    idx: u32,
    piece_size: u32,
    out: []u8,
    stats: *store_mod.Stats,
) !void {
    // Fast path during 2s have_cache TTL (no snapshot/grouping/threads); on
    // miss, coalesce concurrent fillers via `probeTryClaim` to avoid flooding
    // peers' 16-slot inflight cap.
    var cand_buf: [discover.Catalog.cached_cand_cap]discover.PathCand = undefined;
    var ip_buf: [discover.Catalog.cached_cand_cap][discover.Catalog.ip4_text_max]u8 = undefined;
    const wait_deadline_ms = sys.monoMs(cat.io) +| probe_wait_max_ms;
    while (true) {
        const now_ms = sys.monoMs(cat.io);
        if (cat.collectCachedCands(rel, idx, piece_size, now_ms, &cand_buf, &ip_buf)) |cached| {
            return fetchFromCands(gpa, psk, cat, rel, idx, piece_size, out, cached, stats);
        }
        const claim = cat.probeTryClaim(rel);
        const remain_ms = wait_deadline_ms -| now_ms;
        if (claim != .busy or remain_ms <= 0) {
            var probe_held = claim == .claimed;
            defer if (probe_held) cat.probeRelease(rel);
            // Re-check cache in case previous owner just populated it; release
            // claim before fetching so waiters do not stall behind transfer I/O.
            const now2 = sys.monoMs(cat.io);
            if (cat.collectCachedCands(rel, idx, piece_size, now2, &cand_buf, &ip_buf)) |cached| {
                if (probe_held) {
                    cat.probeRelease(rel);
                    probe_held = false;
                }
                return fetchFromCands(gpa, psk, cat, rel, idx, piece_size, out, cached, stats);
            }
            const cands = probeCandidates(gpa, psk, cat, rel, idx, piece_size, stats) catch |err| {
                _ = stats.fill_err_peer.fetchAdd(1, .monotonic);
                return err;
            };
            defer {
                for (cands) |cand| gpa.free(cand.ip);
                gpa.free(cands);
            }
            // Release claim once `have_cache` is populated (before piece transfer).
            if (probe_held) {
                cat.probeRelease(rel);
                probe_held = false;
            }
            return fetchFromCands(gpa, psk, cat, rel, idx, piece_size, out, cands, stats);
        }
        // Park on `Catalog.probe_cond` until owner releases or `probe_wait_max_ms` expires.
        cat.probeWait(rel, remain_ms);
    }
}

test "bodyDeadlineFor survives a want_len past the i64 MiB range" {
    const io = std.testing.io;
    // Sparse files past 8 EiB must saturate (no i64 cast panic or wrap); pin
    // exact delta `mibs * body_deadline_per_mib_ms` (+ <=1s clock drift).
    const empty_before_ms = bodyDeadlineFor(io, 0);
    const huge = std.math.maxInt(u64);
    const deadline_ms = bodyDeadlineFor(io, huge);
    const huge_mibs: i64 = @intCast(@divFloor(huge, 1024 * 1024));
    const grew_huge_ms = deadline_ms - empty_before_ms;
    try std.testing.expect(grew_huge_ms >= huge_mibs * body_deadline_per_mib_ms);
    try std.testing.expect(grew_huge_ms < huge_mibs * body_deadline_per_mib_ms + 1_000);

    // Ordinary 8 MiB piece: base + 8s (+ <=1s clock drift).
    const empty_ms = bodyDeadlineFor(io, 0);
    const piece_ms = bodyDeadlineFor(io, 8 * 1024 * 1024);
    const grew_ms = piece_ms - empty_ms;
    try std.testing.expect(grew_ms >= 8 * body_deadline_per_mib_ms);
    try std.testing.expect(grew_ms < 8 * body_deadline_per_mib_ms + 1_000);
}

test "rangeBps" {
    // Exact rate: 16 MiB over 8 ms.
    const b = rangeBps(16 * 1024 * 1024, 8_000_000);
    try std.testing.expectEqual(@as(f64, 16 * 1024 * 1024) / 0.008, b);
    // Non-positive dt returns 0 (ignored by `Catalog.updateGoodput`).
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, 0));
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, -1));
    // Sub-resolution 1 ns tick (~1.7e16 B/s) exceeds cap -> 0 (keeps prior).
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, 1));
    // 100 GB/s (16 MiB / 160 us) is within `max_sample_bps`.
    const fabric = rangeBps(16 * 1024 * 1024, 160_000);
    try std.testing.expectEqual(@as(f64, 16 * 1024 * 1024) / 0.00016, fabric);
    try std.testing.expect(fabric <= max_sample_bps);
    // Past cap returns 0 (not clamped); zero bytes also returns 0.
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, 1_000));
    try std.testing.expectEqual(@as(f64, 0), rangeBps(0, 8_000_000));
}

test "groupPathsByPeerId orders ties by ip and port, never by arrival order" {
    const gpa = std.testing.allocator;
    // Both arrival permutations must produce identical peer-id and ip/port order
    // (never `getifaddrs` lease arrival order).
    const mk = struct {
        fn path(id: []const u8, ip: []const u8, port: u16, mbps_bps: f64) discover.Path {
            return .{ .peer_id = id, .ip = ip, .port = port, .ewma_bps = mbps_bps, .hops = 0 };
        }
    }.path;
    const fabric = 25e9;
    const mgmt = 1e8;
    const a1 = mk("spark", "10.0.0.9", 18080, fabric); // highest prior...
    const a2 = mk("spark", "10.0.0.5", 18080, mgmt);
    const a3 = mk("spark", "10.0.0.5", 18081, mgmt);
    const b1 = mk("other", "10.1.0.1", 18080, mgmt);

    const groups1 = try groupPathsByPeerId(gpa, &.{ a1, a2, a3, b1 });
    defer {
        for (groups1) |g| gpa.free(g);
        gpa.free(groups1);
    }
    const groups2 = try groupPathsByPeerId(gpa, &.{ b1, a3, a2, a1 });
    defer {
        for (groups2) |g| gpa.free(g);
        gpa.free(groups2);
    }

    try std.testing.expectEqual(@as(usize, 2), groups1.len);
    try std.testing.expectEqual(@as(usize, 2), groups2.len);
    // Outer list sorted by peer_id ("other" < "spark"); ties break by ip, port.
    try std.testing.expectEqualSlices(usize, &.{3}, groups1[0]);
    try std.testing.expectEqualSlices(usize, &.{ 0, 1, 2 }, groups1[1]);
    try std.testing.expectEqualSlices(usize, &.{0}, groups2[0]);
    try std.testing.expectEqualSlices(usize, &.{ 3, 2, 1 }, groups2[1]);
}

test "peerAddrText formats the accepted peer address for security logs" {
    // Formats source IP:port for 401/405/drop security logs (threat-model.md R8).
    var buf: [64]u8 = undefined;
    const lo = loopbackAddr(18080);
    try std.testing.expectEqualStrings("127.0.0.1:18080", peerAddrText(lo, &buf));

    var far = std.mem.zeroes(c.struct_sockaddr_in);
    far.sin_port = std.mem.nativeToBig(u16, 65535);
    far.sin_addr.s_addr = std.mem.nativeToBig(u32, 0xC0A80064); // 192.168.0.100
    try std.testing.expectEqualStrings("192.168.0.100:65535", peerAddrText(far, &buf));

    far.sin_addr.s_addr = std.mem.nativeToBig(u32, 0xFFFFFFFF);
    const widest = "255.255.255.255:65535";
    try std.testing.expectEqualStrings(widest, peerAddrText(far, buf[0..widest.len]));
    try std.testing.expectEqualStrings("unknown", peerAddrText(far, buf[0 .. widest.len - 1]));
    try std.testing.expectEqualStrings("unknown", peerAddrText(lo, buf[0..0]));
}

/// Connected AF_UNIX socketpair with `response` pre-written to `fds[0]`.
fn responsePair(response: []const u8) ![2]c_int {
    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return error.Socket;
    errdefer sys.close(fds[0]);
    errdefer sys.close(fds[1]);
    if (sys.writeAll(fds[0], response) < 0) return error.Write;
    return fds;
}

test "readFlexBodyAlloc consumes body bytes pipelined with the header" {
    const gpa = std.testing.allocator;
    // Head + body coalesced in one read: exercises pipelined tail extraction.
    const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678");
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    const body = try readFlexBodyAlloc(gpa, std.testing.io, pair[1], null);
    defer gpa.free(body);
    try std.testing.expectEqualStrings("12345678", body);
}

test "readFlexBodyAlloc rejects hostile responses" {
    const gpa = std.testing.allocator;

    // Non-200/206 status surfaces as HttpStatus, never parsed as body bytes.
    {
        const pair = try responsePair("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.HttpStatus, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
    // A four-digit status sharing the 200 prefix is not success.
    {
        const pair = try responsePair("HTTP/1.1 2000 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nz");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.HttpStatus, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
    // Content-Length above the 512MiB cap is refused before any allocation.
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 536870913\r\nConnection: close\r\n\r\n");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BodyTooLarge, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
    // A caller-supplied buffer must match Content-Length exactly.
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        var short_dest: [3]u8 = undefined;
        try std.testing.expectError(error.LengthMismatch, readFlexBodyAlloc(gpa, std.testing.io, pair[1], &short_dest));
    }
    // EOF before Content-Length is data loss: ReadIncomplete, not a short read.
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n1234");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        _ = c.shutdown(pair[0], c.SHUT_WR);
        try std.testing.expectError(error.ReadIncomplete, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
}

test "readFlexBodyAlloc keeps the out contract when Content-Length is absent" {
    const gpa = std.testing.allocator;
    // Absent Content-Length must fail `LengthMismatch` against non-empty `out`.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nConnection: close\r\n\r\n");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        var out: [8]u8 = undefined;
        try std.testing.expectError(error.LengthMismatch, readFlexBodyAlloc(gpa, std.testing.io, pair[1], &out));
    }
    // An explicit zero length against an explicitly empty destination is fine.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const body = try readFlexBodyAlloc(gpa, std.testing.io, pair[1], &.{});
        try std.testing.expectEqual(@as(usize, 0), body.len);
    }
}

test "range fetch binds the 206 body to the requested Content-Range" {
    const gpa = std.testing.allocator;
    // Wrong offset with matching length must fail `RangeMismatch`.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/32\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.RangeMismatch, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 16, 23, null, null));
    }
    // A 200 of the right length is not a range reply.
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.HttpStatus, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 7, null, null));
    }
    // Missing Content-Range on 206 fails `MissingContentRange`.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.MissingContentRange, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 7, null, null));
    }
    // Matching range, including an EOF clamp of an over-long request end.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/8\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const body = try readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 999, null, null);
        defer gpa.free(body);
        try std.testing.expectEqualStrings("ABCDEFGH", body);
    }
    // Content-Length must match Content-Range span length.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/8\r\nContent-Length: 4\r\nConnection: close\r\n\r\nABCD");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.LengthMismatch, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 7, null, null));
    }
    // A four-digit status is not 206, even when it shares the "206" prefix.
    {
        const pair = try responsePair("HTTP/1.1 2060\r\nContent-Range: bytes 0-7/8\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.HttpStatus, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 7, null, null));
    }
}

test "range fetch rejects an end outside the complete representation" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{ "0", "7", "6" }) |complete| {
        var response: [256]u8 = undefined;
        const wire = try std.mem.print(&response, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-7/{s}\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH", .{complete});
        const pair = try responsePair(wire);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        var out: [8]u8 = @splat(0);
        try std.testing.expectError(error.BadContentRange, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 7, &out, null));
        try std.testing.expectEqualSlices(u8, &@as([8]u8, @splat(0)), &out);
    }
}

test "readFlexBodyAlloc rejects a malformed Content-Length instead of coercing to 0" {
    const gpa = std.testing.allocator;
    // Regression: invalid/overflowing/signed/grouped CL must fail `BadContentLength`,
    // never coerce to 0.
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 16Mi\r\nConnection: close\r\n\r\n0123456789abcdef");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadContentLength, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
    // Digit runs beyond usize must fail too, not wrap into a small length.
    {
        const pair = try responsePair("HTTP/1.1 206 Partial Content\r\nContent-Length: 99999999999999999999999\r\nConnection: close\r\n\r\n");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadContentLength, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
    // Strict RFC 9110 `1*DIGIT` rejects '+' and '_'.
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: +8\r\nConnection: close\r\n\r\n01234567");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadContentLength, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
    {
        const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 8_0\r\nConnection: close\r\n\r\n01234567");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadContentLength, readFlexBodyAlloc(gpa, std.testing.io, pair[1], null));
    }
}

test "readHeadFullDeadline aborts a dribbled head at the deadline" {
    // Partial head then silence must hit total `HeadTimeout` deadline.
    const pair = try responsePair("");
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    try std.testing.expectEqual(@as(isize, 5), sys.writeAll(pair[0], "GET /"));
    var head_len: usize = 0;
    var total: usize = 0;
    var buf: [64]u8 = undefined;
    const t0 = sys.monoMs(std.testing.io);
    const err = readHeadFullDeadline(std.testing.io, pair[1], &buf, &head_len, &total, t0 + 150);
    try std.testing.expectError(error.HeadTimeout, err);
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "readFlexBodyAllocDeadline aborts a dribbled body at the deadline" {
    // Partial body then silence must hit total `BodyTimeout` deadline.
    const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n1234");
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    const t0 = sys.monoMs(std.testing.io);
    const err = readFlexBodyAllocDeadline(std.testing.allocator, std.testing.io, pair[1], null, t0 + 150);
    try std.testing.expectError(error.BodyTimeout, err);
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "readFlexBodyAllocDeadline and readRangeBodyAllocDeadline keep HeadTimeout" {
    // Wrappers must preserve `HeadTimeout` (never collapse to `error.Head`).
    const gpa = std.testing.allocator;
    {
        const pair = try responsePair("");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const t0 = sys.monoMs(std.testing.io);
        try std.testing.expectError(error.HeadTimeout, readFlexBodyAllocDeadline(gpa, std.testing.io, pair[1], null, t0 - 1));
        try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
    }
    {
        const pair = try responsePair("");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const t0 = sys.monoMs(std.testing.io);
        try std.testing.expectError(error.HeadTimeout, readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 0, 15, null, t0 - 1));
        try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
    }
}

test "readHeadFullDeadline expires an injected budget without waiting real time" {
    // Already-expired budget must return `HeadTimeout` before any blocking syscall.
    const pair = try responsePair("");
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    var head_len: usize = 0;
    var total: usize = 0;
    var buf: [64]u8 = undefined;
    const t0 = sys.monoMs(std.testing.io);
    const err = readHeadFullDeadline(std.testing.io, pair[1], &buf, &head_len, &total, t0 - 1);
    try std.testing.expectError(error.HeadTimeout, err);
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "haveFromHeadDeadline pairs refusal at an expired budget with success at a live one" {
    const gpa = std.testing.allocator;
    const wire = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Piece-Size: 4096\r\nConnection: close\r\n\r\nok";
    const head_len = std.mem.find(u8, wire, "\r\n\r\n").? + 4;
    // Drain head bytes only so staged bitmap body remains on socket.
    const drainHead = struct {
        fn go(fd: c_int, head_bytes: usize) !void {
            var sink: [96]u8 = undefined;
            var got: usize = 0;
            while (got < head_bytes) {
                // Capped so a coalesced read cannot swallow staged body
                // bytes past the head.
                got += try sys.readOnce(fd, sink[0 .. head_bytes - got]);
            }
        }
    }.go;
    // Expired budget refuses even staged bytes; live budget parses normally.
    {
        const pair = try responsePair(wire);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try drainHead(pair[1], head_len);
        const t0 = sys.monoMs(std.testing.io);
        try std.testing.expectError(error.BodyTimeout, haveFromHeadDeadline(gpa, std.testing.io, pair[1], wire[0..head_len], head_len, head_len, t0 - 1));
    }
    {
        // Live injected budget matches normal parsing.
        const pair = try responsePair(wire);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try drainHead(pair[1], head_len);
        const rep = try haveFromHeadDeadline(gpa, std.testing.io, pair[1], wire[0..head_len], head_len, head_len, sys.monoMs(std.testing.io) + 60_000);
        defer gpa.free(rep.bits);
        try std.testing.expectEqualSlices(u8, "ok", rep.bits);
        try std.testing.expectEqual(@as(u32, 4096), rep.piece_size);
    }
}

test "streamRange honors the response body budget in both directions" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-budget");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-budget");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Two pieces at piece size 16, warmed so streamRange takes the sendfile
    // path against a real cache data file.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 57 + 5);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/budget.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();

    const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", srv.port(), "budget.bin", 0, 31);
    gpa.free(warm);

    const f = srv.store.lookupRef("budget.bin").?;
    defer srv.store.releaseFile(f);

    // Expired budget must send 0 bytes and count `http_send_err` immediately.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        const pair = try responsePair("");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const t0 = sys.monoMs(std.testing.io);
        streamRange(&srv.server, pair[1], f, .{ .off = 0, .len = pattern.len }, pattern.len, -1, t0 - 1);
        try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_send_err.load(.monotonic));
        var probe: [1]u8 = undefined;
        try std.testing.expect(c.recv(pair[0], &probe, probe.len, c.MSG_PEEK | c.MSG_DONTWAIT) < 0);
    }
    // Live budget: the same range streams in full.
    {
        const pair = try responsePair("");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        streamRange(&srv.server, pair[1], f, .{ .off = 0, .len = pattern.len }, pattern.len, -1, sys.monoMs(std.testing.io) + 60_000);
        var got: [pattern.len]u8 = undefined;
        const n = sys.readOnce(pair[0], &got) catch 0;
        try std.testing.expectEqual(@as(usize, got.len), n);
        try std.testing.expectEqualSlices(u8, &pattern, &got);
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_send_err.load(.monotonic));
    }
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        serveHave(&srv.server, -1, "budget.bin");
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_send_err.load(.monotonic));
        serveData(&srv.server, -1, "budget.bin", .{ .start = 0, .end = 31 });
        try std.testing.expectEqual(@as(u64, 3), srv.store.stats.http_send_err.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_5xx.load(.monotonic));
    }
    // Plain `reply`/`replyStatus` sends on a bad fd count `http_send_err` too.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        reply(&srv.server, -1, "HTTP/1.1 200 OK\r\n\r\n");
        try std.testing.expectEqual(@as(u64, 4), srv.store.stats.http_send_err.load(.monotonic));
        replyStatus(&srv.server, -1, "404 Not Found");
        try std.testing.expectEqual(@as(u64, 5), srv.store.stats.http_send_err.load(.monotonic));
    }
}

test "server start and stop" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    var server = Server{
        .gpa = gpa,
        .io = std.testing.io,
        .psk = "secret",
        .store = &st,
    };
    // Port 0 picks a free ephemeral port (no collision with host :18080).
    try server.bindOne("127.0.0.1", 0);
    try std.testing.expectEqual(@as(usize, 1), server.listen_fds.items.len);
    const bound_port = boundPort(server.listen_fds.items[0]);
    try std.testing.expect(bound_port > 0);
    server.stop();
    try std.testing.expectEqual(@as(usize, 0), server.listen_fds.items.len);
    // `stop()` must close the listener so the same port can be rebound.
    try server.bindOne("127.0.0.1", bound_port);
    try std.testing.expectEqual(@as(usize, 1), server.listen_fds.items.len);
    try std.testing.expectEqual(bound_port, boundPort(server.listen_fds.items[0]));
    server.stop();
    try std.testing.expectEqual(@as(usize, 0), server.listen_fds.items.len);
}

test "duplicate bind of a live port fails instead of sharing it" {
    // Duplicate bind on a live port must fail (EADDRINUSE), never share via SO_REUSEPORT.
    const gpa = std.testing.allocator;
    var first = Server{
        .gpa = gpa,
        .io = std.testing.io,
        .psk = "secret",
        .store = undefined,
    };
    try first.bindOne("127.0.0.1", 0);
    const port = boundPort(first.listen_fds.items[0]);
    try std.testing.expect(port > 0);

    var second = Server{
        .gpa = gpa,
        .io = std.testing.io,
        .psk = "other-secret",
        .store = undefined,
    };
    try std.testing.expectError(error.Bind, second.bindOne("127.0.0.1", port));
    // The refused bind must not leave a listener behind.
    try std.testing.expectEqual(@as(usize, 0), second.listen_fds.items.len);

    first.stop();
}

test "adoptListenFd serves /ping on the inherited fd without bind" {
    const gpa = std.testing.allocator;
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-adopt-o");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-adopt-c");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    var first = Server{ .gpa = gpa, .io = std.testing.io, .psk = "adopt-secret", .store = &st };
    try first.bindOne("127.0.0.1", 0);
    try std.testing.expectEqual(@as(usize, 1), first.listen_fds.items.len);
    const fd = first.listen_fds.items[0];
    const port = boundPort(fd);
    try std.testing.expect(port > 0);
    try std.testing.expect(!sys.reuseportIsOn(fd));
    first.detachListenFds();

    var adopted = Server{ .gpa = gpa, .io = std.testing.io, .psk = "adopt-secret", .store = &st };
    try adopted.adoptListenFd(fd);
    defer adopted.stop();
    try std.testing.expectEqual(@as(usize, 1), adopted.listen_fds.items.len);
    try std.testing.expect(sys.fdIsCloexec(adopted.listen_fds.items[0]));
    try std.testing.expect(!sys.reuseportIsOn(adopted.listen_fds.items[0]));

    adopted.running.store(true, .release);
    const accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{ &adopted, adopted.listen_fds.items[0] });
    defer {
        adopted.running.store(false, .release);
        _ = c.shutdown(adopted.listen_fds.items[0], c.SHUT_RDWR);
        accept_thread.join();
        adopted.closePool();
        {
            const deadline = sys.monoMs(std.testing.io) +| 5_000;
            while (adopted.isBusy() and sys.monoMs(std.testing.io) < deadline)
                sys.sleepMs(std.testing.io, 1);
        }
    }

    {
        var res = try roundTrip(port, "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer adopt-secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, res.items, "\r\n\r\nok"));
    }
    {
        var res = try roundTrip(port, "GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 401 "));
    }

    var second = Server{ .gpa = gpa, .io = std.testing.io, .psk = "other", .store = &st };
    try std.testing.expectError(error.Bind, second.bindOne("127.0.0.1", port));
    try std.testing.expectEqual(@as(usize, 0), second.listen_fds.items.len);
}

test "adoptListenFd refuses a non-listening fd and a reuseport listener" {
    // Verify `adoptListenFd` rejects non-listening and SO_REUSEPORT fds.
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-adopt-reject-o");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-adopt-reject-c");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = "adopt-secret", .store = &st };
    defer srv.stop();

    // Non-listening socket passes getsockname but must fail `NotListening`.
    const plain = sys.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (plain < 0) return error.SkipZigTest;
    defer sys.close(plain);
    var plain_addr = loopbackAddr(0);
    try std.testing.expectEqual(@as(i32, 0), sys.getsockname(plain, &plain_addr));
    try std.testing.expectEqual(error.NotListening, srv.adoptListenFd(plain));
    try std.testing.expectEqual(@as(usize, 0), srv.listen_fds.items.len);

    // SO_REUSEPORT listener must fail `ReusePort` without closing caller's fd.
    const rp = sys.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (rp < 0) return error.SkipZigTest;
    defer sys.close(rp);
    var on: c_int = 1;
    try std.testing.expectEqual(
        @as(c_int, 0),
        std.c.setsockopt(rp, c.SOL_SOCKET, @intCast(c.SO_REUSEPORT), @ptrCast(&on), @sizeOf(c_int)),
    );
    sys.setReuseAddr(rp);
    var addr = loopbackAddr(0);
    try std.testing.expectEqual(@as(i32, 0), sys.bind(rp, &addr));
    try std.testing.expectEqual(@as(i32, 0), sys.listen(rp, 1));
    try std.testing.expect(sys.reuseportIsOn(rp));
    try std.testing.expectEqual(error.ReusePort, srv.adoptListenFd(rp));
    // A refused fd is left with its owner, not adopted and closed here.
    try std.testing.expectEqual(@as(usize, 0), srv.listen_fds.items.len);
    try std.testing.expect(sys.reuseportIsOn(rp));
}

test "bindAll collapses duplicate specs and refuses an already-bound port" {
    const gpa = std.testing.allocator;
    const spec = struct {
        fn addr(port: u16) proto.LeaseAddr {
            return .{ .ip = "", .port = port };
        }
    }.addr;

    // Duplicate port-0 specs deduplicate to one listener; live port conflicts fail `error.Bind`.
    var dedup = Server{ .gpa = gpa, .io = std.testing.io, .psk = "secret", .store = undefined };
    defer dedup.stop();
    try dedup.bindAll(&.{ spec(0), spec(0) });
    try std.testing.expectEqual(@as(usize, 1), dedup.listen_fds.items.len);
    const port = boundPort(dedup.listen_fds.items[0]);
    try std.testing.expect(port > 0);

    // Later `bindAll` appends rather than resetting `listen_fds`.
    try dedup.bindAll(&.{spec(0)});
    try std.testing.expectEqual(@as(usize, 2), dedup.listen_fds.items.len);

    // Conflicting port fails loudly (EADDRINUSE) without adding a listener.
    var refused = Server{ .gpa = gpa, .io = std.testing.io, .psk = "secret", .store = undefined };
    defer refused.stop();
    try std.testing.expectError(error.Bind, refused.bindAll(&.{spec(port)}));
    try std.testing.expectEqual(@as(usize, 0), refused.listen_fds.items.len);
}

test "fault tolerance: bad psk fetchHave fails with http status" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-psk");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-psk");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "correct_secret");
    defer srv.stop();
    const port = srv.port();

    // Wrong PSK -> 401; suppress expected server warning from test stderr.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    const err = fetchHave(gpa, std.testing.io, "wrong_secret", "127.0.0.1", port, "foo.bin");
    try std.testing.expectError(error.HttpStatus, err);

    // 401 bumps `http_unauthorized` only (never `http_5xx` or `http_ok`).
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_unauthorized.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_5xx.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
}

test "request bodies are drained: pipelined bytes are not re-waited and replies survive" {
    // Pre-auth body drain preserves replies across close: pipelined (discounted,
    // no timeout stall), separately sent, and unauthorized (401 survives).
    const gpa = std.testing.allocator;
    var bb: [128]u8 = undefined;
    const base_d = try sys.scratchDir(&bb, "modelfs-srv-drain-base");
    defer sys.deleteTree(std.testing.io, base_d);
    var obuf: [160]u8 = undefined;
    const origin_d = try std.mem.print(&obuf, "{s}/origin", .{base_d});
    var cbuf: [160]u8 = undefined;
    const cache_d = try std.mem.print(&cbuf, "{s}/cache", .{base_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(origin_d, 0o755));
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cache_d, 0o755));
    defer sys.deleteTree(std.testing.io, base_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "correct_secret");
    defer srv.stop();
    const port = srv.port();

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Pipelined head+body: must finish well under the 10s drain budget.
    {
        const fd = try dial(std.testing.io, "127.0.0.1", port, null);
        defer sys.close(fd);
        const msg = "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer correct_secret\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        try std.testing.expect(sys.writeAll(fd, msg) > 0);
        const t0 = sys.monoMs(std.testing.io);
        var acc: [512]u8 = undefined;
        var got: usize = 0;
        while (got < acc.len) {
            const n = sys.readOnce(fd, acc[got..]) catch break;
            if (n == 0) break;
            got += n;
            if (std.mem.find(u8, acc[0..got], "ok") != null) break;
        }
        const elapsed = sys.monoMs(std.testing.io) - t0;
        try std.testing.expect(std.mem.find(u8, acc[0..got], "200") != null);
        try std.testing.expect(elapsed < 5000);
    }

    // Body sent after head: drained and 200 returned.
    {
        const fd = try dial(std.testing.io, "127.0.0.1", port, null);
        defer sys.close(fd);
        const head = "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer correct_secret\r\nContent-Length: 8\r\nConnection: close\r\n\r\n";
        try std.testing.expect(sys.writeAll(fd, head) > 0);
        try std.testing.expect(sys.writeAll(fd, "12345678") > 0);
        var acc: [512]u8 = undefined;
        var got: usize = 0;
        while (got < acc.len) {
            const n = sys.readOnce(fd, acc[got..]) catch break;
            if (n == 0) break;
            got += n;
            if (std.mem.find(u8, acc[0..got], "ok") != null) break;
        }
        try std.testing.expect(std.mem.find(u8, acc[0..got], "200") != null);
    }

    // Unauthorized with a body: the 401 must survive the close.
    {
        const fd = try dial(std.testing.io, "127.0.0.1", port, null);
        defer sys.close(fd);
        const msg = "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
        try std.testing.expect(sys.writeAll(fd, msg) > 0);
        var acc: [512]u8 = undefined;
        var got: usize = 0;
        while (got < acc.len) {
            const n = sys.readOnce(fd, acc[got..]) catch break;
            if (n == 0) break;
            got += n;
            if (std.mem.find(u8, acc[0..got], "401") != null) break;
        }
        try std.testing.expect(std.mem.find(u8, acc[0..got], "401") != null);
    }
}

test "fault tolerance: traversal path is rejected with 400" {
    const gpa = std.testing.allocator;
    var bb: [128]u8 = undefined;
    // Per-pid scratch base so `../secret.txt` is an isolated sibling of `origin/`.
    const base_d = try sys.scratchDir(&bb, "modelfs-srv-trav-base");
    defer sys.deleteTree(std.testing.io, base_d);
    var obuf: [160]u8 = undefined;
    const origin_d = try std.mem.print(&obuf, "{s}/origin", .{base_d});
    var cbuf: [160]u8 = undefined;
    const cache_d = try std.mem.print(&cbuf, "{s}/cache", .{base_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(origin_d, 0o755));
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cache_d, 0o755));
    defer sys.deleteTree(std.testing.io, base_d);

    // A secret outside the origin must be unreadable even with the right PSK.
    var sbuf: [192]u8 = undefined;
    const secret_fp = try std.mem.print(&sbuf, "{s}/secret.txt", .{base_d});
    var zbuf: [192]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zbuf, secret_fp), "topsecret"));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "correct_secret");
    defer srv.stop();
    const port = srv.port();

    // Single-pass decode rejects `../secret.txt` (400); literal `%2e%2e` misses (404).
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "../secret.txt"));
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "../secret.txt", 0, 8));
    // Double-encoded dots stay literal `%2e%2e` -> origin 404 (`PeerMiss`).
    try std.testing.expectError(error.PeerMiss, fetchHave(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "%2e%2e/secret.txt"));
    // Absolute paths are refused too, not silently re-rooted into the origin.
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "/etc/passwd"));
}

test "peer /have and /data hide .cluster the way FUSE does" {
    // `.cluster` control plane must 404 on `/have` and `/data` (matches FUSE ENOENT).
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-cluster");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-cluster");
    defer sys.deleteTree(std.testing.io, cache_d);

    var cbuf: [192]u8 = undefined;
    const cluster_dir = try std.mem.print(&cbuf, "{s}/.cluster", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(cluster_dir, 0o755));
    var lbuf: [224]u8 = undefined;
    var lz: [224]u8 = undefined;
    const lease_fp = try std.mem.print(&lbuf, "{s}/spark1.json", .{cluster_dir});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&lz, lease_fp), "{\"id\":\"spark1\",\"until\":4102444800,\"addrs\":[]}"));
    // Prefix only: `.clusterfoo` is a normal model file.
    const model_fp = try std.mem.print(&lbuf, "{s}/.clusterfoo", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&lz, model_fp), "weights"));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    var res = try roundTrip(port, "GET /have?path=.cluster%2Fspark1.json HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer res.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 404 Not Found\r\n"));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));

    var data = try roundTrip(port, "GET /data?path=.cluster%2Fspark1.json HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=0-15\r\nConnection: close\r\n\r\n");
    defer data.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, data.items, "HTTP/1.1 404 Not Found\r\n"));
    // `.cluster` 404 runs before `/data`'s Range check.
    var norange = try roundTrip(port, "GET /data?path=.cluster HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer norange.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, norange.items, "HTTP/1.1 404 Not Found\r\n"));
    var model = try roundTrip(port, "GET /have?path=.clusterfoo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer model.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, model.items, "HTTP/1.1 200 OK\r\n"));
    // Percent-encoded `%2ecluster` still matches `relIsCluster` after `decodePath`.
    var encoded = try roundTrip(port, "GET /have?path=%2ecluster HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer encoded.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, encoded.items, "HTTP/1.1 404 Not Found\r\n"));
}

test "origin stat failures answer 502 while true misses stay healthy 404s" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-originfail");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-originfail");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Symlink loop yields deterministic ELOOP (even as root); `deleteTree` unlinks it.
    var lb: [192]u8 = undefined;
    var tz: [192]u8 = undefined;
    var lz: [192]u8 = undefined;
    const loop_fp = try std.mem.print(&lb, "{s}/loop", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink(try sys.toZ(&tz, "loop"), try sys.toZ(&lz, loop_fp)));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // Suppress expected `replyOriginStat` warning from test stderr.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // Origin ELOOP -> 502 (`HttpStatus`), not 404 (`PeerMiss`), bumping `http_5xx`.
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "loop/x.bin"));
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "loop/x.bin", 0, 8));

    // Both 502s must land in `http_5xx`.
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_5xx.load(.monotonic));

    // True ENOENT stays healthy 404 (`PeerMiss`) without bumping `http_5xx`.
    try std.testing.expectError(error.PeerMiss, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "gone.bin"));

    // `http_5xx` unchanged by healthy 404.
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_5xx.load(.monotonic));
}

test "a path too long for the origin answers 400 on /have and /data alike" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-longpath");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-longpath");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // `relOk`-clean 4096-byte path triggers ENAMETOOLONG on origin join -> 400 (not 502).
    const long_rel = &@as([4096]u8, @splat('a'));

    {
        var req_buf: [8192]u8 = undefined;
        const req = try std.mem.print(&req_buf, "GET /have?path={s} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n", .{long_rel});
        var res = try roundTrip(port, req);
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        var req_buf: [8192]u8 = undefined;
        const req = try std.mem.print(&req_buf, "GET /data?path={s} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=0-7\r\nConnection: close\r\n\r\n", .{long_rel});
        var res = try roundTrip(port, req);
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 400 Bad Request\r\n"));
    }
    // Client 400s must not bump `http_5xx`.
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_5xx.load(.monotonic));
}

test "a symlink planted at an origin model path is a miss, never served" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-origsym");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-origsym");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Origin symlink `steal.bin -> secret.txt` must never be served or cached.
    var sz: [192]u8 = undefined;
    const secret_fp = try std.mem.print(&sz, "{s}/secret.txt", .{origin_d});
    var zbuf: [192]u8 = undefined;
    const secret_z = try sys.toZ(&zbuf, secret_fp);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(secret_z, "topsecret"));
    var lz: [192]u8 = undefined;
    const link_fp = try std.mem.print(&sz, "{s}/steal.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink(secret_z, try sys.toZ(&lz, link_fp)));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // `S_IFLNK` fails the regular-file gate -> 404 on both routes, `http_5xx == 0`.
    try std.testing.expectError(error.PeerMiss, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "steal.bin"));
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "steal.bin", 0, 8));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_5xx.load(.monotonic));

    // The target file still holds exactly what the planter wrote.
    var rbuf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("topsecret", try sys.readFileBuf(&rbuf, secret_z));

    // A regular origin file keeps serving through the same server.
    var fz: [192]u8 = undefined;
    const real_z = try sys.toZ(&fz, try std.mem.print(&lz, "{s}/real.bin", .{origin_d}));
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(real_z, "modelbytes"));
    const got = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "real.bin", 0, 9);
    defer gpa.free(got);
    try std.testing.expectEqualStrings("modelbytes", got);
}

/// Read the kernel-assigned port back from a listening socket (for port 0).
fn boundPort(fd: c_int) u16 {
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    if (sys.getsockname(fd, &addr) != 0) return 0;
    return std.mem.bigToNative(u16, addr.sin_port);
}

/// Loopback `sockaddr_in` helper (127.0.0.1:port).
fn loopbackAddr(port: u16) c.struct_sockaddr_in {
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = std.mem.nativeToBig(u16, port);
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x7F000001); // 127.0.0.1
    return addr;
}

/// Reserves and releases a kernel-picked loopback TCP port for unreachable-dial tests.
fn freeTcpPort() !u16 {
    const lfd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(lfd >= 0);
    defer sys.close(lfd);
    var addr = loopbackAddr(0);
    try std.testing.expectEqual(@as(i32, 0), sys.bind(lfd, &addr));
    var got = std.mem.zeroes(c.struct_sockaddr_in);
    try std.testing.expectEqual(@as(i32, 0), sys.getsockname(lfd, &got));
    return std.mem.bigToNative(u16, got.sin_port);
}

/// Test harness: heap-allocated `Store` + ephemeral-port `Server` + accept thread.
/// `stop()` is the sole shutdown/destroy path.
const TestServer = struct {
    gpa: std.mem.Allocator,
    store: store_mod.Store,
    server: Server,
    accept_thread: ?std.Thread = null,

    fn start(gpa: std.mem.Allocator, origin: []const u8, cache: []const u8, piece_size: u32, psk: []const u8) !*TestServer {
        // After `errdefer ts.stop()`, all cleanup flows through `stop()` (which frees `ts`).
        const ts = try gpa.create(TestServer);
        ts.* = .{
            .gpa = gpa,
            .store = store_mod.Store.init(gpa, std.testing.io, origin, cache, piece_size),
            .server = undefined,
        };
        ts.server = .{ .gpa = gpa, .io = std.testing.io, .psk = psk, .store = &ts.store };
        errdefer ts.stop();
        try ts.server.bindOne("127.0.0.1", 0);
        if (ts.port() == 0) return error.Bind;
        ts.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{ &ts.server, ts.server.listen_fds.items[0] });
        return ts;
    }

    fn port(self: *TestServer) u16 {
        return boundPort(self.server.listen_fds.items[0]);
    }

    fn stop(self: *TestServer) void {
        // Clear `running` before shutdown so `acceptLoop` exits cleanly.
        self.server.running.store(false, .release);
        for (self.server.listen_fds.items) |fd| _ = c.shutdown(fd, c.SHUT_RDWR);
        if (self.accept_thread) |t| t.join();
        self.server.closePool();
        // Drain handlers/workers up to 30s before freeing (matches `State.deinit`);
        // leak on timeout rather than use-after-free a live thread's `Store`.
        const deadline = sys.monoMs(self.server.io) +| 30_000;
        while (self.server.isBusy() and sys.monoMs(self.server.io) < deadline) {
            sys.sleepMs(self.server.io, 10);
        }
        self.server.stop();
        if (self.server.isBusy()) {
            std.debug.print("TestServer: peer handler still inflight after drain; leaking server\n", .{});
            return;
        }
        self.store.deinit();
        self.gpa.destroy(self);
    }
};

test "fault tolerance: dial unreachable peer fails gracefully" {
    // Reserve a kernel-picked free port, then release it: dialing a closed
    // port must fail with Connect.
    const err = dial(std.testing.io, "127.0.0.1", try freeTcpPort(), null);
    try std.testing.expectError(error.Connect, err);
}

test "dial expires an injected budget that is already spent" {
    // Already-expired budget returns `ConnectTimeout` before creating a socket.
    const t0 = sys.monoMs(std.testing.io);
    const err = dial(std.testing.io, "10.255.255.255", 18080, t0 - 1);
    try std.testing.expectError(error.ConnectTimeout, err);
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "dial clamps the connect wait to an injected budget's remainder" {
    // Unroutable RFC1918 sink: connect wait must clamp to injected 250 ms budget.
    const t0 = sys.monoMs(std.testing.io);
    const err = dial(std.testing.io, "10.255.255.255", 18080, t0 + 250);
    if (err) |_| {
        try std.testing.expect(false);
    } else |e| {
        try std.testing.expect(e == error.Connect or e == error.ConnectTimeout);
    }
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

/// Sends one raw request on a fresh loopback connection and reads until EOF.
fn roundTrip(port: u16, req: []const u8) !std.ArrayList(u8) {
    const gpa = std.testing.allocator;
    var addr = loopbackAddr(port);
    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(fd >= 0);
    defer sys.close(fd);
    sys.setSockTimeout(fd, 5000);
    try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, fd, &addr, 5000));
    try std.testing.expect(sys.writeAll(fd, req) == @as(isize, @intCast(req.len)));
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = sys.readOnce(fd, &buf) catch break;
        if (n == 0) break;
        try out.appendSlice(gpa, buf[0..n]);
        if (out.items.len > 64 * 1024) return error.ResponseTooBig;
    }
    return out;
}

test "handleConn counts a targetless request line as malformed" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-notarget");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-notarget");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();

    // Targetless request line ("HELP") counts in `http_malformed` and closes silently.
    var addr = loopbackAddr(srv.port());
    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(fd >= 0);
    defer sys.close(fd);
    sys.setSockTimeout(fd, 5000);
    try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, fd, &addr, 5000));
    const before = srv.store.stats.http_malformed.load(.monotonic);
    _ = try std.testing.expectEqual(@as(isize, 8), sys.writeAll(fd, "HELP\r\n\r\n"));
    // The handler replies nothing and closes; EOF is the signal it finished
    // with our connection (the counter bump precedes the deferred close).
    var sink: [64]u8 = undefined;
    while (true) {
        const n = sys.readOnce(fd, &sink) catch break;
        if (n == 0) break;
    }
    try std.testing.expectEqual(before + 1, srv.store.stats.http_malformed.load(.monotonic));

    // Oversized unterminated head (`max_head_bytes` of 'A') also counts in `http_malformed`.
    const cfd2 = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(cfd2 >= 0);
    defer sys.close(cfd2);
    sys.setSockTimeout(cfd2, 5000);
    try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, cfd2, &addr, 5000));
    var flood: [max_head_bytes]u8 = undefined;
    @memset(&flood, 'A');
    _ = try std.testing.expectEqual(@as(isize, @intCast(flood.len)), sys.writeAll(cfd2, &flood));
    while (true) {
        const n = sys.readOnce(cfd2, &sink) catch break;
        if (n == 0) break;
    }
    try std.testing.expectEqual(before + 2, srv.store.stats.http_malformed.load(.monotonic));
}

test "peer GET requests require a complete request line" {
    const fixture = try DataFixture.create(std.testing.allocator);
    defer fixture.destroy();

    for ([_][]const u8{ "/ping", "/have?path=m.bin", "/data?path=m.bin" }) |target| {
        for ([_][]const u8{ "", " ", " HTTP/1.1 extra", " garbage", " HTTP/1.x" }) |suffix| {
            var req_buf: [256]u8 = undefined;
            const req = try std.mem.print(&req_buf, "GET {s}{s}\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-15\r\n\r\n", .{ target, suffix });
            var reply_buf: [512]u8 = undefined;
            const got = try stageRequest(&fixture.srv, req, &reply_buf);
            try std.testing.expectEqualStrings("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", got);
        }
    }
    for ([_][]const u8{ "HTTP/1.0", "HTTP/1.1" }) |version| {
        var req_buf: [256]u8 = undefined;
        const req = try std.mem.print(&req_buf, "GET /ping {s}\r\nAuthorization: Bearer fuzz-psk\r\n\r\n", .{version});
        var reply_buf: [512]u8 = undefined;
        const got = try stageRequest(&fixture.srv, req, &reply_buf);
        try std.testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nok"));
    }
    try std.testing.expectEqual(@as(u64, 0), fixture.st.stats.http_ok.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), fixture.st.stats.http_completed.load(.monotonic));
}

test "peer GET requests reject malformed Content-Length consistently" {
    const fixture = try DataFixture.create(std.testing.allocator);
    defer fixture.destroy();

    for ([_][]const u8{ "/ping", "/have?path=m.bin", "/data?path=m.bin" }) |target| {
        for ([_][]const u8{ "", "+0", "-1", "0_0", "nope", "18446744073709551616" }) |length| {
            var req_buf: [256]u8 = undefined;
            const req = try std.mem.print(&req_buf, "GET {s} HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\ncOnTeNt-LeNgTh: {s}\r\nRange: bytes=0-15\r\n\r\n", .{ target, length });
            var reply_buf: [512]u8 = undefined;
            const got = try stageRequest(&fixture.srv, req, &reply_buf);
            try std.testing.expectEqualStrings("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", got);
        }
    }
    try std.testing.expectEqual(@as(u64, 0), fixture.st.stats.http_ok.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), fixture.st.stats.http_completed.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), fixture.st.stats.http_5xx.load(.monotonic));

    for ([_][]const u8{ "/ping", "/have?path=m.bin", "/data?path=m.bin" }) |target| {
        for ([_][]const u8{ "", "Content-Length: 0\r\n", "Content-Length: 00\r\n" }) |header| {
            var req_buf: [256]u8 = undefined;
            const req = try std.mem.print(&req_buf, "GET {s} HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n{s}Range: bytes=0-15\r\n\r\n", .{ target, header });
            try serveDataCheck(fixture, req);
        }
    }
    try serveDataCheck(fixture, "GET /ping HTTP/1.1\r\nContent-Length: nope\r\n\r\n");
    try serveDataCheck(fixture, "POST /ping HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nContent-Length: nope\r\n\r\n");
}

test "peer wire integers accept zero padding on every endpoint and response" {
    const gpa = std.testing.allocator;
    const fixture = try DataFixture.create(gpa);
    defer fixture.destroy();
    const zeros = &@as([32]u8, @splat('0'));

    for ([_][]const u8{ "/ping", "/have?path=m.bin", "/data?path=m.bin" }, [_][]const u8{ "200", "200", "206" }) |target, status| {
        var req_buf: [512]u8 = undefined;
        const req = try std.mem.print(&req_buf, "GET {s} HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nContent-Length: {s}\r\nRange: bytes={s}0-{s}15\r\n\r\n", .{ target, zeros, zeros, zeros });
        var reply_buf: [512]u8 = undefined;
        const got = try stageRequest(&fixture.srv, req, &reply_buf);
        try std.testing.expect(got.len >= 12);
        try std.testing.expectEqualStrings(status, got[9..12]);
        try serveDataCheck(fixture, req);
    }

    const have_wire = "HTTP/1.1 200 OK\r\nX-Piece-Size: " ++ zeros ++ "16\r\nContent-Length: " ++ zeros ++ "1\r\n\r\n\x01";
    const have = try haveFromHead(gpa, std.testing.io, -1, have_wire, have_wire.len - 1, have_wire.len);
    defer gpa.free(have.bits);
    try std.testing.expectEqual(@as(u32, 16), have.piece_size);
    try std.testing.expectEqualSlices(u8, &.{1}, have.bits);

    const data_wire = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes " ++ zeros ++ "16-" ++ zeros ++ "23/" ++ zeros ++ "48\r\nContent-Length: " ++ zeros ++ "8\r\n\r\nABCDEFGH";
    const pair = try responsePair(data_wire);
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    var out: [8]u8 = undefined;
    const body = try readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 16, 23, &out, null);
    try std.testing.expectEqualStrings("ABCDEFGH", body);
}

test "peer paths reject incomplete percent escapes and preserve encoded percent names" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-escape");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-escape");
    defer sys.deleteTree(std.testing.io, cache_d);

    var fz: [192]u8 = undefined;
    for ([_][]const u8{ "100%", "%2" }) |name| {
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.joinZ(&fz, origin_d, name), "weights"));
    }
    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();

    for ([_][]const u8{ "have", "data" }) |route| {
        for ([_][]const u8{ "%", "%2", "100%", "missing%2", "%20%", "%25%2" }) |path| {
            var req_buf: [256]u8 = undefined;
            const req = try std.mem.print(&req_buf, "GET /{s}?path={s} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=0-6\r\nConnection: close\r\n\r\n", .{ route, path });
            var res = try roundTrip(srv.port(), req);
            defer res.deinit(gpa);
            try std.testing.expectEqualStrings("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", res.items);
        }
    }
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_5xx.load(.monotonic));

    for ([_][]const u8{ "100%", "%2" }) |name| {
        const body = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", srv.port(), name, 0, 6);
        defer gpa.free(body);
        try std.testing.expectEqualStrings("weights", body);
        const have = try fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", srv.port(), name);
        defer gpa.free(have.bits);
        try std.testing.expectEqualSlices(u8, &.{1}, have.bits);
    }
}

test "serveHave answers with the exact cached bitfield blob" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-have");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-have");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Two pieces at piece size 16; warm both so /have must advertise both.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 13 + 1);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/bits.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();
    const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "bits.bin", 0, 31);
    gpa.free(warm);

    // Raw bitfield + `X-Piece-Size` grid header.
    const rep = try fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "bits.bin");
    defer gpa.free(rep.bits);
    try std.testing.expectEqual(@as(usize, 1), rep.bits.len);
    try std.testing.expectEqual(@as(u8, 0b00000011), rep.bits[0]);
    try std.testing.expectEqual(@as(u32, 16), rep.piece_size);
    // Expect 1 `/data` 206 (32 B, 2 origin fills) + 1 `/have` 200 (1 B bitmap).
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_ok.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 33), srv.store.stats.bytes_to_peer.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.fills_origin.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 32), srv.store.stats.bytes_from_origin.load(.monotonic));
    // Data-plane replies move `http_nanos` (unlike untimed `/ping`).
    // `http_completed`/`http_nanos` are charged in a defer after the reply is
    // sent, so poll for completion instead of racing the serving thread.
    {
        const deadline = sys.monoMs(std.testing.io) +| 5_000;
        while (srv.store.stats.http_completed.load(.monotonic) < 2 and sys.monoMs(std.testing.io) < deadline)
            sys.sleepMs(std.testing.io, 1);
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_completed.load(.monotonic));
    }
    try std.testing.expect(srv.store.stats.http_nanos.load(.monotonic) > 0);

    // Directories answer 404 (regular files only).
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(try sys.joinZ(&fz, origin_d, "sub")), 0o755));
    var res = try roundTrip(port, "GET /have?path=sub HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer res.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 404 Not Found\r\n"));
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_ok.load(.monotonic));
}

test "serveHave refuses a bitmap above the fetch body bound before opening a cache entry" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-havebig");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-havebig");
    defer sys.deleteTree(std.testing.io, cache_d);

    // piece_size 1: a file whose piece count makes bytesLen one past
    // max_have_body_bytes. Sparse truncate so the origin does not store 128 MiB.
    const over_bytes = max_have_body_bytes + 1;
    const nbits: u32 = @intCast(over_bytes * 8 - 7);
    try std.testing.expectEqual(over_bytes, piece.Bitfield.bytesLen(nbits));
    var fbuf: [192]u8 = undefined;
    var fz: [c.PATH_MAX]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/huge.bin", .{origin_d});
    const z = try sys.toZ(&fz, fp);
    const ofd = sys.open(z, c.O_CREAT | c.O_RDWR | c.O_NOFOLLOW, 0o644);
    try std.testing.expect(ofd >= 0);
    try std.testing.expectEqual(@as(i32, 0), sys.ftruncate(ofd, nbits));
    try std.testing.expectEqual(@as(i32, 0), sys.closeWrite(ofd));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 1, "secret");
    defer srv.stop();
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", srv.port(), "huge.bin"));
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_5xx.load(.monotonic));
    // Must refuse before `cacheEntry`/`get` allocates the >16 MiB bitfield.
    try std.testing.expectEqual(@as(usize, 0), srv.store.files.count());
}

test "fetchHave surfaces the advertised piece size and rejects malformed ones" {
    const gpa = std.testing.allocator;
    // `haveFromHead` is `fetchHave` minus dial; test via socketpair.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Piece-Size: 4194304\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head ++ "ab");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const rep = try haveFromHead(gpa, std.testing.io, pair[1], head ++ "ab", head.len, head.len + 2);
        defer gpa.free(rep.bits);
        try std.testing.expectEqualStrings("ab", rep.bits);
        try std.testing.expectEqual(@as(u32, 4 * 1024 * 1024), rep.piece_size);
    }
    // No header (an older peer): piece size unknown (0), bits still served.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head ++ "z");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const rep = try haveFromHead(gpa, std.testing.io, pair[1], head ++ "z", head.len, head.len + 1);
        defer gpa.free(rep.bits);
        try std.testing.expectEqual(@as(u32, 0), rep.piece_size);
    }
    // Healthy 404 -> `PeerMiss` (excluded from `probe_err`).
    {
        const head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.PeerMiss, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // Malformed `X-Piece-Size` fails `BadPieceSize` (uncached).
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: huge\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadPieceSize, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // Strict `1*DIGIT` rejects '+' and '_'.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: +16\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadPieceSize, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: 16_0\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadPieceSize, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // Explicit `X-Piece-Size: 0` is malformed (absent header is unknown).
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: 0\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadPieceSize, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // Prefix match would treat 2000 as 200 and 4040 as a healthy miss.
    {
        const head = "HTTP/1.1 2000 OK\r\nContent-Length: 1\r\nX-Piece-Size: 16\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.HttpStatus, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    {
        const head = "HTTP/1.1 4040 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.HttpStatus, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
}

test "haveFromHead refuses a bitmap above the /have body bound before allocating" {
    const gpa = std.testing.allocator;
    // Content-Length past `max_have_body_bytes` (16 MiB) must fail `BodyTooLarge` pre-alloc.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\nX-Piece-Size: 16777216\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BodyTooLarge, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // Exactly at the bound is admitted (body staged below); one past the
    // piece-size u32 range fails `BadPieceSize`, not a truncating cast.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: 4294967296\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadPieceSize, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: 4294967295\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head ++ "z");
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        const rep = try haveFromHead(gpa, std.testing.io, pair[1], head ++ "z", head.len, head.len + 1);
        defer gpa.free(rep.bits);
        try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), rep.piece_size);
        try std.testing.expectEqualStrings("z", rep.bits);
    }
    // Malformed Content-Length fails `BadContentLength` (not coerced to 0).
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: nope\r\nX-Piece-Size: 16\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadContentLength, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
}

test "peer http dispatch answers ping, wrong method, and unknown paths" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-dispatch");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-dispatch");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // `/ping` liveness probe: 200 text/plain "ok", untimed (`http_ok`/`http_nanos` == 0).
    {
        var res = try roundTrip(port, "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.find(u8, res.items, "Content-Type: text/plain\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, res.items, "\r\n\r\nok"));
        // Untimed liveness probe: counters stay 0.
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_nanos.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_completed.load(.monotonic));
    }
    // Non-GET with valid auth -> 405 with `Allow: GET` (RFC 9110 §15.5.5).
    {
        var res = try roundTrip(port, "POST /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.find(u8, res.items, "Allow: GET\r\n") != null);
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_405.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_unauthorized.load(.monotonic));
    }
    // Control-byte method -> 405, sanitized via `displayName` in log.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        var res = try roundTrip(port, "FOO\nforged GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.find(u8, res.items, "Allow: GET\r\n") != null);
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_405.load(.monotonic));
    }
    // Missing bearer -> 401 with `WWW-Authenticate: Bearer` (RFC 9110 §15.5.2);
    // auth runs before method gate so unauthed POST is 401, not 405.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        var res = try roundTrip(port, "GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 401 Unauthorized\r\n"));
        try std.testing.expect(std.mem.find(u8, res.items, "WWW-Authenticate: Bearer\r\n") != null);
        var post = try roundTrip(port, "POST /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        defer post.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, post.items, "HTTP/1.1 401 Unauthorized\r\n"));
        try std.testing.expect(std.mem.find(u8, post.items, "Allow: GET") == null);
        // Both unauthed requests bump `http_unauthorized`, leaving `http_405` at 2.
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_unauthorized.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_405.load(.monotonic));
    }
    // Unknown routes always answer 404 before `?path=` validation.
    {
        for ([_][]const u8{
            "GET /nope HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n",
            "GET /nope?path=x.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n",
            "GET /nope?path=%zz HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n",
            "GET /nope?path=..%2Fx HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n",
        }) |req| {
            var res = try roundTrip(port, req);
            defer res.deinit(gpa);
            try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 404 Not Found\r\n"));
        }
    }
    // Routed `/have` and `/data` without valid `?path=` answer 400 pre-storage.
    {
        var res = try roundTrip(port, "GET /have HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        var res = try roundTrip(port, "GET /data HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=0-0\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 400 Bad Request\r\n"));
    }
    {
        var res = try roundTrip(port, "GET /have?path= HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 400 Bad Request\r\n"));
    }
    // /data still demands its Range header (a client error, not a full-file
    // send) and types the 206 body like /have does.
    {
        var fbuf: [192]u8 = undefined;
        var fz: [192]u8 = undefined;
        const fp = try std.mem.print(&fbuf, "{s}/r.bin", .{origin_d});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), "data"));
        {
            var res = try roundTrip(port, "GET /data?path=r.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
            defer res.deinit(gpa);
            try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 400 Bad Request\r\n"));
        }
        {
            var res = try roundTrip(port, "GET /data?path=r.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n");
            defer res.deinit(gpa);
            try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 206 Partial Content\r\n"));
            try std.testing.expect(std.mem.find(u8, res.items, "Content-Type: application/octet-stream\r\n") != null);
            try std.testing.expect(std.mem.endsWith(u8, res.items, "\r\n\r\ndata"));
            // Data-plane 206 must bump `http_ok` and `http_nanos`.
            try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_ok.load(.monotonic));
            {
                const deadline = sys.monoMs(std.testing.io) +| 5_000;
                while (srv.store.stats.http_completed.load(.monotonic) < 1 and sys.monoMs(std.testing.io) < deadline)
                    sys.sleepMs(std.testing.io, 1);
                try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_completed.load(.monotonic));
            }
            try std.testing.expect(srv.store.stats.http_nanos.load(.monotonic) > 0);
        }
        // Directory on `/data` answers 404 (matches `/have`), never 502.
        try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(try sys.joinZ(&fz, origin_d, "subdir")), 0o755));
        {
            var res = try roundTrip(port, "GET /data?path=subdir HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=0-15\r\nConnection: close\r\n\r\n");
            defer res.deinit(gpa);
            try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 404 Not Found\r\n"));
        }
        // A miss must not look like a transfer: http_ok stays the 206 above.
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_ok.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_completed.load(.monotonic));
        {
            var res = try roundTrip(port, "GET /have?path=missing.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
            defer res.deinit(gpa);
            try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 404 Not Found\r\n"));
        }
        try std.testing.expectEqual(@as(u64, 3), srv.store.stats.http_completed.load(.monotonic));
        {
            var res = try roundTrip(port, "GET /data?path=r.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=99-100\r\nConnection: close\r\n\r\n");
            defer res.deinit(gpa);
            try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 416 "));
        }
        try std.testing.expectEqual(@as(u64, 4), srv.store.stats.http_completed.load(.monotonic));
    }
}

test "serveData replies 500 when the cache refuses hydrated bytes" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-rocache");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-rocache");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Regression: cache write failure after origin read must reply 500, not 404.
    var pattern: [16]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 53);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/ro.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // Directory at cache data path forces EISDIR on `openCache` even as root.
    try std.testing.expectEqual(@as(i32, 0), srv.store.ensureLayout());
    var dbuf: [c.PATH_MAX]u8 = undefined;
    const dp = try srv.store.cacheDataPath(&dbuf, "ro.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(std.mem.span(dp), 0o755));

    // Expected-path warning; keep it off the runner's stderr like sibling
    // fault-tolerance tests do.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const fd = try sendRequest(std.testing.io, "secret", "127.0.0.1", port, "ro.bin", .{ .start = 0, .end = 15 });
    defer sys.close(fd);
    var head_buf: [8192]u8 = undefined;
    var head_len: usize = 0;
    var total_read: usize = 0;
    try readHeadFull(std.testing.io, fd, &head_buf, &head_len, &total_read);
    // The status must name the server-side cache failure (500), not 404.
    try std.testing.expect(std.mem.startsWith(u8, head_buf[0..head_len], "HTTP/1.1 500"));
    // Expect 500, `http_5xx == 1`, `fill_err_cache == 1`, `http_ok == 0`.
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_5xx.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_cache.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
}

test "serve joins its accept loops once stop shuts the listeners down" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-serve");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-serve");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    var server = Server{ .gpa = gpa, .io = std.testing.io, .psk = "secret", .store = &st };
    try server.bindOne("127.0.0.1", 0);
    // `serve()` must join every accept loop promptly after `stop()` (`accept_loops == 0`).
    const t = try std.Thread.spawn(.{}, Server.serve, .{&server});
    server.stop();
    t.join();
    // Verify no accept loop was stranded beyond `serve()`'s join.
    try std.testing.expectEqual(@as(u32, 0), server.accept_loops.load(.monotonic));
}

test "acceptLoop exits instead of spinning when the listen fd is unusable" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-accept");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-accept");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    var server = Server{ .gpa = gpa, .io = std.testing.io, .psk = "secret", .store = &st };
    // The loop's own report of the dead fd is the point of this test; raising
    // the print threshold keeps that expected line off the runner's stderr.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    // Closed/invalid fd (EBADF) must exit `acceptLoop` immediately (not spin at 50 Hz).
    const t0 = sys.monoMs(std.testing.io);
    const t = try std.Thread.spawn(.{}, acceptLoop, .{ &server, @as(c_int, 0x4000_0000) });
    t.join();
    try std.testing.expectEqual(@as(u32, 0), server.accept_loops.load(.monotonic));
    // Returned because the fd is dead, not because stop() cleared running.
    try std.testing.expect(server.running.load(.acquire));
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "acceptLoop closes connections beyond the inflight handler cap" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-cap-o");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-cap-c");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();

    // Open `max_inflight + 8` idle connections; excess 8 must close with EOF.
    const n_conns: usize = Server.max_inflight + 8;
    var fds: [n_conns]c_int = undefined;
    var addr = loopbackAddr(srv.port());
    for (&fds) |*fd| {
        fd.* = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
        try std.testing.expect(fd.* >= 0);
        try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, fd.*, &addr, 5000));
    }
    defer for (&fds) |fd| sys.close(fd);

    // Poll for EOF on the 8 rejected connections (absorbs scheduler delay).
    const expect_eof = n_conns - Server.max_inflight;
    var eof: usize = 0;
    var waited: u32 = 0;
    while (waited < 500) : (waited += 1) {
        eof = 0;
        for (&fds) |fd| {
            var probe: [1]u8 = undefined;
            if (c.recv(fd, &probe, probe.len, c.MSG_PEEK | c.MSG_DONTWAIT) == 0) eof += 1;
        }
        if (eof >= expect_eof) break;
        sys.sleepMs(std.testing.io, 10);
    }
    try std.testing.expectEqual(@as(usize, expect_eof), eof);
}

test "serveData fills every piece of a multi-piece range" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-multi");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-multi");
    defer sys.deleteTree(std.testing.io, cache_d);

    // 32-byte file, 16-byte pieces: range 0..31 spans exactly two pieces.
    // Regression: only the first piece was hydrated, the rest served zeros.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/two.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    const body = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "two.bin", 0, 31);
    defer gpa.free(body);
    try std.testing.expectEqual(@as(usize, 32), body.len);
    try std.testing.expectEqualSlices(u8, &pattern, body);
}

test "serveData serves ranges beyond 64MiB" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-big");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-big");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Sparse 70 MiB file (5x16 MiB pieces): range past 64 MiB, so a flat 64 MiB cap would truncate it.
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/big.bin", .{origin_d});
    {
        const fd = sys.open(try sys.toZ(&fz, fp), c.O_WRONLY | c.O_CREAT, 0o644);
        try std.testing.expect(fd >= 0);
        defer sys.close(fd);
        try std.testing.expectEqual(@as(i32, 0), sys.ftruncate(fd, 70 * 1024 * 1024));
    }

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16 * 1024 * 1024, "secret");
    defer srv.stop();
    const port = srv.port();

    const total: u64 = 70 * 1024 * 1024;
    const body = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "big.bin", 0, total - 1);
    defer gpa.free(body);
    try std.testing.expectEqual(total, body.len);
    for (body, 0..) |b, i| {
        if (b != 0) {
            std.debug.print("nonzero byte at {d}\n", .{i});
            return error.TestUnexpectedResult;
        }
    }
}

test "serveData clamps an over-long range end to EOF" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-clamp");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-clamp");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Regression: bytes=0-<past EOF> was answered 416 even though the range
    // is satisfiable; HTTP clients use over-long ends to ask for the rest.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/tail.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    const body = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "tail.bin", 0, pattern.len + 999_999);
    defer gpa.free(body);
    try std.testing.expectEqual(pattern.len, body.len);
    try std.testing.expectEqualSlices(u8, &pattern, body);

    // A start inside the file with an over-long end serves only the tail.
    const tail = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "tail.bin", 30, 999_999);
    defer gpa.free(tail);
    try std.testing.expectEqualSlices(u8, pattern[30..], tail);
}

test "serveData answers an open-ended range with the file tail" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-open");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-open");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Ordinary HTTP clients ask for the rest of a file with "bytes=N-";
    // the endpoint must treat it like any over-long explicit end.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 29 + 7);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/open.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();

    var addr = loopbackAddr(srv.port());
    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(fd >= 0);
    defer sys.close(fd);
    try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, fd, &addr, 5000));
    var req_buf: [256]u8 = undefined;
    const req = try std.mem.print(&req_buf, "GET /data?path=open.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer secret\r\nRange: bytes=16-\r\nConnection: close\r\n\r\n", .{});
    try std.testing.expectEqual(@as(isize, @intCast(req.len)), sys.writeAll(fd, req));
    const body = try readFlexBodyAlloc(gpa, std.testing.io, fd, null);
    defer gpa.free(body);
    try std.testing.expectEqual(pattern.len - 16, body.len);
    try std.testing.expectEqualSlices(u8, pattern[16..], body);
}

test "serveData counts as access for cull recency" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-recency");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-recency");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Two pieces at piece size 16; both warmed so the second fetch takes the
    // fully-cached sendfile path, which (unlike readCache) stamps nothing.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 91);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/rec.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "rec.bin", 0, 31);
    defer gpa.free(warm);

    // Age the entry past punchPiece's 10s recency window, as it would sit
    // between peer requests on an otherwise idle node under cull pressure.
    {
        const f = srv.store.lookupRef("rec.bin").?;
        defer srv.store.releaseFile(f);
        f.mu.lockUncancelable(std.testing.io);
        f.last_access.store(sys.monoSec(std.testing.io) - 3600, .monotonic);
        f.mu.unlock(std.testing.io);
    }

    // Regression: sendfile serve must update `last_access` so cull cannot punch mid-stream.
    const body = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "rec.bin", 0, 31);
    defer gpa.free(body);
    try std.testing.expectEqualSlices(u8, &pattern, body);

    const f = srv.store.lookupRef("rec.bin").?;
    defer srv.store.releaseFile(f);
    try std.testing.expect(sys.monoSec(std.testing.io) - f.last_access.load(.monotonic) < 10);
}

test "serveData serves a legal path whose encoded form exceeds 8KiB" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-longname");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-longname");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Deep non-ASCII rel (`é/` -> 9 encoded bytes) pushes request line past 8 KiB
    // while staying inside `max_head_bytes` and `PATH_MAX`.
    var rel_buf: [4096]u8 = undefined;
    var rl: usize = 0;
    while (rl + "f.bin".len + 3 <= 3000) : (rl += 3) {
        @memcpy(rel_buf[rl..][0..3], "\xc3\xa9/");
    }
    @memcpy(rel_buf[rl..][0.."f.bin".len], "f.bin");
    rl += "f.bin".len;
    const rel = rel_buf[0..rl];
    try std.testing.expect(proto.relOk(rel));

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const fp = try sys.joinZ(&pbuf, origin_d, rel);
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(std.mem.span(fp)), 0o755));
    const body = "payload";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(fp, body));

    // Combine max-length rel with `proto.max_psk_bytes` secret in one request frame.
    const psk = &@as([proto.max_psk_bytes]u8, @splat('k'));
    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, psk);
    defer srv.stop();

    const got = try fetchRange(gpa, std.testing.io, psk, "127.0.0.1", srv.port(), rel, 0, body.len - 1);
    defer gpa.free(got);
    try std.testing.expectEqualStrings(body, got);
}

test "serveData refuses ranges starting past EOF with 416" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-416");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-416");
    defer sys.deleteTree(std.testing.io, cache_d);

    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/tiny.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), "abc"));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // Start at/after EOF is genuinely unsatisfiable; the non-200/206 status
    // surfaces as HttpStatus through fetchRange.
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "tiny.bin", 3, 9));
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "tiny.bin", 100, 200));
    // Inverted range stays refused too.
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "tiny.bin", 2, 1));

    // 416 includes `Content-Range: bytes */3` (RFC 9110 §15.5.17/§14.4).
    var res = try roundTrip(port, "GET /data?path=tiny.bin HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nRange: bytes=3-9\r\nConnection: close\r\n\r\n");
    defer res.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 416 Range Not Satisfiable\r\n"));
    try std.testing.expect(std.mem.find(u8, res.items, "Content-Range: bytes */3\r\n") != null);
}

test "fillFromPeers probes concurrently and streams piece into out" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-ffp-o");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-ffp-c");
    defer sys.deleteTree(std.testing.io, cache_d);

    // 16-byte file on the having peer; a second peer's origin lacks it.
    var pattern: [16]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 37);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/one.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // Warm the having peer through its own /data path: /have advertises
    // cached pieces only, so piece 0 must be hydrated before any probe.
    const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "one.bin", 0, 15);
    gpa.free(warm);

    var ob2: [128]u8 = undefined;
    var cb2: [128]u8 = undefined;
    const origin2 = try sys.scratchDir(&ob2, "modelfs-ffp-o2");
    defer sys.deleteTree(std.testing.io, origin2);
    const cache2 = try sys.scratchDir(&cb2, "modelfs-ffp-c2");
    defer sys.deleteTree(std.testing.io, cache2);
    const srv2 = try TestServer.start(gpa, origin2, cache2, 16, "secret");
    defer srv2.stop();
    const port2 = srv2.port();

    // Two peers: first misses (/have 404 -> !have), second serves the piece.
    var cat = discover.Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{
        .peer_id = "empty",
        .ip = "127.0.0.1",
        .port = port2,
        .ewma_bps = 1e9,
        .hops = 0,
    });
    try cat.paths.append(gpa, .{
        .peer_id = "full",
        .ip = "127.0.0.1",
        .port = port,
        .ewma_bps = 1e9,
        .hops = 0,
    });

    var out: [16]u8 = undefined;
    try fillFromPeers(gpa, "secret", &cat, "one.bin", 0, 16, &out, &srv.store.stats);
    try std.testing.expectEqualSlices(u8, &pattern, &out);
    // Healthy 404 (`PeerMiss`) is cached as empty bitmap and excluded from `probe_err`.
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.probe_err.load(.monotonic));
    // Cached 404 returns `false` (not `null`), preventing re-dial on next piece.
    const t_hit = sys.monoMs(cat.io);
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("one.bin", "127.0.0.1", port2, 0, 16, t_hit));
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("one.bin", "127.0.0.1", port, 0, 16, t_hit));

    // Regression: empty `out` (truncate race) must fail `LengthMismatch` -> `NoPeer`
    // without range-end underflow, bumping `fill_err_peer`.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "one.bin", 0, 16, &.{}, &srv.store.stats));
        // Attempted transfer failure bumps `fill_err_peer` (benign NoPeer below does not).
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));
    }
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));

    // No candidate has the piece: NoPeer surfaces (caller falls back to NFS).
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "missing.bin", 0, 16, &out, &srv.store.stats));
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));
    // Both 404s cached -> second fill skips wire (`probe_err == 0`, `fill_err_peer == 1`).
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("missing.bin", "127.0.0.1", port, 0, 16, sys.monoMs(cat.io)));
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("missing.bin", "127.0.0.1", port2, 0, 16, sys.monoMs(cat.io)));
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "missing.bin", 0, 16, &out, &srv.store.stats));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.probe_err.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));
}

test "fillFromPeers counts candidate allocation failure and releases the probe claim" {
    const gpa = std.testing.allocator;
    var cat = discover.Catalog.init(gpa, std.testing.io, "/unused", "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{
        .peer_id = "peer",
        .ip = "127.0.0.1",
        .port = 18080,
        .ewma_bps = 1e9,
        .hops = 0,
    });
    var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    var stats: store_mod.Stats = .{};
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.OutOfMemory, fillFromPeers(failing.allocator(), "secret", &cat, "x.bin", 0, 16, &out, &stats));
    try std.testing.expectEqual(@as(u64, 1), stats.fill_err_peer.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), stats.probe_err.load(.monotonic));
    try std.testing.expectEqual(discover.Catalog.ProbeClaim.claimed, cat.probeTryClaim("x.bin"));
    cat.probeRelease("x.bin");
}

test "fillFromPeers counts failed /have probes but not healthy misses" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-probe-o");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-probe-c");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    // Reserve a free port, then release it: dialing it fails with Connect,
    // the wire shape of a dead or partitioned peer.
    const dead_port = try freeTcpPort();

    var cat = discover.Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{
        .peer_id = "dead",
        .ip = "127.0.0.1",
        .port = dead_port,
        .ewma_bps = 1e9,
        .hops = 0,
    });

    // Dead peer failure must bump `probe_err`.
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "x.bin", 0, 16, &out, &st.stats));
    try std.testing.expectEqual(@as(u64, 1), st.stats.probe_err.load(.monotonic));
}

test "fillFromPeers probes on its own once the shared-walk wait runs out" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-ffp-o-stale");
    defer sys.deleteTree(std.testing.io, origin_d);
    var cb: [128]u8 = undefined;
    const cache_d = try sys.scratchDir(&cb, "modelfs-ffp-c-stale");
    defer sys.deleteTree(std.testing.io, cache_d);
    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    const dead_port = try freeTcpPort();
    var cat = discover.Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{
        .peer_id = "dead",
        .ip = "127.0.0.1",
        .port = dead_port,
        .ewma_bps = 1e9,
        .hops = 0,
    });

    // Abandoned probe claim: after `probe_wait_max_ms`, waiter probes independently
    // without stealing or releasing the existing owner's claim.
    try std.testing.expectEqual(discover.Catalog.ProbeClaim.claimed, cat.probeTryClaim("x.bin"));
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "x.bin", 0, 16, &out, &st.stats));
    try std.testing.expectEqual(@as(u64, 1), st.stats.probe_err.load(.monotonic));
    // Original owner's claim remains intact.
    try std.testing.expectEqual(discover.Catalog.ProbeClaim.busy, cat.probeTryClaim("x.bin"));
    cat.probeRelease("x.bin");
}

test "fillFromPeers excludes peers whose advertised piece size differs" {
    const gpa = std.testing.allocator;
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    var ob: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-ffp-o-grid");
    defer sys.deleteTree(std.testing.io, origin_d);
    var pattern: [16]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 41 + 3);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/grid.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    // Misaligned 64M-grid peer listed first must be skipped as grid mismatch.
    var mb: [128]u8 = undefined;
    const cache_mis = try sys.scratchDir(&mb, "modelfs-ffp-c-mis");
    defer sys.deleteTree(std.testing.io, cache_mis);
    const srv_mis = try TestServer.start(gpa, origin_d, cache_mis, 64 * 1024 * 1024, "secret");
    defer srv_mis.stop();
    const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", srv_mis.port(), "grid.bin", 0, 15);
    gpa.free(warm);

    // Aligned 16-byte-grid peer serves the piece.
    var nb: [128]u8 = undefined;
    const cache_ok = try sys.scratchDir(&nb, "modelfs-ffp-c-ok");
    defer sys.deleteTree(std.testing.io, cache_ok);
    const srv_ok = try TestServer.start(gpa, origin_d, cache_ok, 16, "secret");
    defer srv_ok.stop();
    const warm2 = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", srv_ok.port(), "grid.bin", 0, 15);
    gpa.free(warm2);

    var cat = discover.Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{
        .peer_id = "mis",
        .ip = "127.0.0.1",
        .port = srv_mis.port(),
        .ewma_bps = 1e9,
        .hops = 0,
    });
    try cat.paths.append(gpa, .{
        .peer_id = "ok",
        .ip = "127.0.0.1",
        .port = srv_ok.port(),
        .ewma_bps = 1e9,
        .hops = 0,
    });

    var out: [16]u8 = undefined;
    var stats: store_mod.Stats = .{};
    try fillFromPeers(gpa, "secret", &cat, "grid.bin", 0, 16, &out, &stats);
    try std.testing.expectEqualSlices(u8, &pattern, &out);
    try std.testing.expectEqual(@as(u64, 1), stats.probe_err.load(.monotonic));
    try std.testing.expectEqual(@as(?bool, null), cat.haveHas("grid.bin", "127.0.0.1", srv_mis.port(), 0, 16, sys.monoMs(cat.io)));
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("grid.bin", "127.0.0.1", srv_ok.port(), 0, 16, sys.monoMs(cat.io)));

    // With only the misaligned holder listed, nothing may answer at all:
    // NoPeer surfaces and the caller falls through to the origin tier.
    _ = cat.paths.pop();
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "grid.bin", 0, 16, &out, &stats));
    try std.testing.expectEqual(@as(u64, 2), stats.probe_err.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), stats.fill_err_peer.load(.monotonic));
}

test "probeSlots runs every group exactly once under concurrent workers" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-probe-once");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-probe-once");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Plant the origin file so every holder can warm it.
    {
        var fbuf: [192]u8 = undefined;
        var fz: [192]u8 = undefined;
        const fp = try std.mem.print(&fbuf, "{s}/probe-once.bin", .{origin_d});
        const pattern: [16]u8 = @splat(0x5a);
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));
    }

    // 5 warmed holders + 1 dead peer (6 groups): every group probed once.
    const n_groups = 6;
    const n_holders = 5;
    var holders: [n_holders]*TestServer = undefined;
    for (&holders) |*srv| {
        var hb: [128]u8 = undefined;
        const hcache = try sys.scratchDir(&hb, "modelfs-c-probe-holder");
        srv.* = try TestServer.start(gpa, origin_d, hcache, 16, "secret");
    }
    defer for (&holders) |srv| srv.stop();
    for (&holders) |srv| {
        const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", srv.port(), "probe-once.bin", 0, 15);
        gpa.free(warm);
    }

    var cat = discover.Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    var pid_bufs: [n_groups][16]u8 = undefined;
    for (&holders, 0..n_holders) |srv, gi| {
        const pb = &pid_bufs[gi];
        const pid = try std.mem.print(pb, "holder{d}", .{gi});
        try cat.paths.append(gpa, .{
            .peer_id = pid,
            .ip = "127.0.0.1",
            .port = srv.port(),
            .ewma_bps = 1e9,
            .hops = 0,
        });
    }
    const dead_pid = try std.mem.print(&pid_bufs[n_groups - 1], "dead", .{});
    const dead_port = try freeTcpPort();
    try cat.paths.append(gpa, .{
        .peer_id = dead_pid,
        .ip = "127.0.0.1",
        .port = dead_port,
        .ewma_bps = 1e9,
        .hops = 0,
    });

    const paths = try cat.snapshot(gpa);
    defer discover.Catalog.freeSnapshot(gpa, paths);
    const groups = try groupPathsByPeerId(gpa, paths);
    defer {
        for (groups) |g| gpa.free(g);
        gpa.free(groups);
    }
    try std.testing.expectEqual(@as(usize, n_groups), groups.len);

    var slots: [n_groups]?bool = @splat(null);
    var stats: store_mod.Stats = .{};
    try probeSlots(gpa, "secret", &cat, "probe-once.bin", 0, 16, paths, groups, &slots, &stats);

    // Holders -> true + cached; dead -> null + uncached + `probe_err == 1`.
    var seen_holder: [n_holders]bool = @splat(false);
    var seen_dead = false;
    for (groups, 0..) |g, gi| {
        const pid = paths[g[0]].peer_id;
        if (std.mem.startsWith(u8, pid, "holder")) {
            try std.testing.expectEqual(@as(?bool, true), slots[gi]);
            seen_holder[pid[pid.len - 1] - '0'] = true;
            try std.testing.expectEqual(@as(?bool, true), cat.haveHas("probe-once.bin", paths[g[0]].ip, paths[g[0]].port, 0, 16, sys.monoMs(cat.io)));
        } else {
            try std.testing.expectEqual(@as(?bool, null), slots[gi]);
            seen_dead = true;
        }
    }
    for (seen_holder) |seen| try std.testing.expect(seen);
    try std.testing.expect(seen_dead);
    try std.testing.expectEqual(@as(?bool, null), cat.haveHas("probe-once.bin", "127.0.0.1", dead_port, 0, 16, sys.monoMs(cat.io)));
    try std.testing.expectEqual(@as(u64, 1), stats.probe_err.load(.monotonic));
}

const seed_reply_ok = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX-Piece-Size: 4096\r\nConnection: close\r\n\r\nabc");
const seed_reply_206 = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
const seed_reply_miss = fuzzcorpus.entry("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
const seed_reply_huge_cl = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 536870913\r\nConnection: close\r\n\r\n");
const seed_reply_bad_ps = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: huge\r\nConnection: close\r\n\r\nz");
const seed_reply_short_body = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n1234");
const seed_reply_garbage = fuzzcorpus.entry("HTTP/1.0 500 oops\r\n\r\n");
const seed_reply_dup_header = fuzzcorpus.entry("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nCONTENT-LENGTH: 99999999999\r\nX-Piece-Size: 16\r\nConnection: close\r\n\r\nok");
const seed_reply_206_cr = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 0-1/16\r\nConnection: close\r\n\r\nhi");
const seed_reply_206_cr_mismatch = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 8-9/16\r\nConnection: close\r\n\r\nhi");
const seed_reply_206_cr_star = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 0-1/*\r\nConnection: close\r\n\r\nhi");
const seed_reply_206_cr_inverted = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 10-1/16\r\nConnection: close\r\n\r\nhi");
const seed_reply_206_cr_eq = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes=0-1/16\r\nConnection: close\r\n\r\nhi");
const seed_reply_plus_cl = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: +3\r\nX-Piece-Size: 16\r\nConnection: close\r\n\r\nabc");
const seed_reply_underscore_cl = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\nX-Piece-Size: 16\r\nConnection: close\r\n\r\n0123456789");
const seed_reply_plus_ps = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: +16\r\nConnection: close\r\n\r\nz");
const seed_reply_zero_ps = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: 0\r\nConnection: close\r\n\r\nz");
const seed_reply_status_2000 = fuzzcorpus.entry("HTTP/1.1 2000 OK\r\nContent-Length: 1\r\nX-Piece-Size: 16\r\nConnection: close\r\n\r\nz");
const seed_reply_status_4040 = fuzzcorpus.entry("HTTP/1.1 4040 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
const seed_reply_206_cl_mismatch = fuzzcorpus.entry("HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\nContent-Range: bytes 0-7/8\r\nConnection: close\r\n\r\nABCD");
const seed_reply_bitmap = fuzzcorpus.entry("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Piece-Size: 4096\r\nConnection: close\r\n\r\n\x01\x80");

const fuzz_reply_corpus = [_][]const u8{
    &seed_reply_ok,
    &seed_reply_206,
    &seed_reply_miss,
    &seed_reply_huge_cl,
    &seed_reply_bad_ps,
    &seed_reply_short_body,
    &seed_reply_garbage,
    &seed_reply_dup_header,
    &seed_reply_206_cr,
    &seed_reply_206_cr_mismatch,
    &seed_reply_206_cr_star,
    &seed_reply_206_cr_inverted,
    &seed_reply_206_cr_eq,
    &seed_reply_plus_cl,
    &seed_reply_underscore_cl,
    &seed_reply_plus_ps,
    &seed_reply_zero_ps,
    &seed_reply_status_2000,
    &seed_reply_status_4040,
    &seed_reply_206_cl_mismatch,
    &seed_reply_bitmap,
};

/// Pre-writes `wire` into `fds[0]` and closes write end; false on setup error.
fn stageWire(wire: []const u8, out: *[2]c_int) bool {
    out.* = .{ -1, -1 };
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, out) != 0) return false;
    const staged = sys.writeAll(out[0], wire) == @as(isize, @intCast(wire.len));
    sys.close(out[0]);
    return staged;
}

/// Independent `HaveBits.hasPiece` oracle (direct bit-shift, independent of `piece.bitIsSet`).
fn refHasPiece(bits: []const u8, piece_size: u32, idx: u32, local_piece_size: u32) bool {
    if (piece_size != 0 and piece_size != local_piece_size) return false;
    const byte_i = @divFloor(@as(usize, idx), 8);
    if (byte_i >= bits.len) return false;
    return bits[byte_i] & (@as(u8, 1) << @intCast(idx % 8)) != 0;
}

/// Independent `checkRangeReply` oracle: 206, first `Content-Range` in
/// `[start, end]`, and `Content-Length` (absent -> 0) matching span length.
fn refCheckRangeReply(head: []const u8, start: u64, end: u64) !void {
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    if (!proto.Testing.httpStatusIs(head[0..status_end], 206)) return error.HttpStatus;
    const cr = blk: {
        var pos: usize = status_end + 2;
        while (pos <= head.len) {
            const rel_end = std.mem.find(u8, head[pos..], "\r\n") orelse head.len - pos;
            const line = head[pos .. pos + rel_end];
            if (line.len == 0) break;
            if (std.mem.findScalar(u8, line, ':')) |colon| {
                if (colon == "Content-Range".len and std.ascii.eqlIgnoreCase(line[0..colon], "Content-Range")) {
                    var v = line[colon + 1 ..];
                    while (v.len > 0 and (v[0] == ' ' or v[0] == '\t')) v = v[1..];
                    while (v.len > 0 and (v[v.len - 1] == ' ' or v[v.len - 1] == '\t')) v = v[0 .. v.len - 1];
                    break :blk v;
                }
            }
            pos += rel_end + 2;
        }
        return error.MissingContentRange;
    };
    const s = std.mem.trim(u8, cr, " \t");
    const prefix = "bytes ";
    if (s.len < prefix.len) return error.BadContentRange;
    for (prefix, s[0..prefix.len]) |expected, actual| {
        if (std.ascii.toLower(actual) != expected) return error.BadContentRange;
    }
    const body = s[prefix.len..];
    const dash = std.mem.findScalar(u8, body, '-') orelse return error.BadContentRange;
    const rest = body[dash + 1 ..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return error.BadContentRange;
    const a = proto.Testing.digitsU64(body[0..dash]) orelse return error.BadContentRange;
    const b = proto.Testing.digitsU64(rest[0..slash]) orelse return error.BadContentRange;
    if (b < a) return error.BadContentRange;
    const complete_s = rest[slash + 1 ..];
    if (!(complete_s.len == 1 and complete_s[0] == '*')) {
        const complete = proto.Testing.digitsU64(complete_s) orelse return error.BadContentRange;
        if (complete <= b) return error.BadContentRange;
    }
    if (a != start or b < start or b > end) return error.RangeMismatch;
    const cl_str = blk: {
        var pos: usize = status_end + 2;
        while (pos <= head.len) {
            const rel_end = std.mem.find(u8, head[pos..], "\r\n") orelse head.len - pos;
            const line = head[pos .. pos + rel_end];
            if (line.len == 0) break;
            if (std.mem.findScalar(u8, line, ':')) |colon| {
                if (colon == "Content-Length".len and std.ascii.eqlIgnoreCase(line[0..colon], "Content-Length")) {
                    var v = line[colon + 1 ..];
                    while (v.len > 0 and (v[0] == ' ' or v[0] == '\t')) v = v[1..];
                    while (v.len > 0 and (v[v.len - 1] == ' ' or v[v.len - 1] == '\t')) v = v[0 .. v.len - 1];
                    break :blk v;
                }
            }
            pos += rel_end + 2;
        }
        break :blk "0";
    };
    const cl = proto.Testing.digitsU64(cl_str) orelse return error.BadContentLength;
    const want = std.math.add(u64, b - a, 1) catch return error.LengthMismatch;
    if (cl != want) return error.LengthMismatch;
}

fn fuzzHaveReplyOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var wire_buf: [2048]u8 = undefined;
    const wire = wire_buf[0..smith.slice(&wire_buf)];

    // `/have` allocating leg (`haveFromHead`); out-buffer leg below runs on all inputs.
    {
        var fds: [2]c_int = undefined;
        defer sys.close(fds[1]);
        if (stageWire(wire, &fds)) {
            var head_buf: [8192]u8 = undefined;
            var head_len: usize = 0;
            var total_read: usize = 0;
            if (readHeadFull(std.testing.io, fds[1], &head_buf, &head_len, &total_read)) |_| {
                if (haveFromHead(gpa, std.testing.io, fds[1], &head_buf, head_len, total_read)) |rep| {
                    defer gpa.free(rep.bits);
                    const head = head_buf[0..head_len];
                    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.TestUnexpectedResult;
                    try std.testing.expect(proto.httpStatusIs(head[0..status_end], 200));
                    try std.testing.expect(proto.Testing.httpStatusIs(head[0..status_end], 200));
                    try std.testing.expect(!proto.Testing.httpStatusIs(head[0..status_end], 206));
                    try std.testing.expect(!proto.Testing.httpStatusIs(head[0..status_end], 404));
                    const cl_str, const ps_str = proto.headerGet2(head, "Content-Length", "X-Piece-Size");
                    const want_len = std.math.cast(usize, proto.parseU64Fast(cl_str orelse "0") orelse 0) orelse 0;
                    try std.testing.expectEqual(want_len, rep.bits.len);
                    try std.testing.expect(total_read >= head_len + rep.bits.len);
                    try std.testing.expectEqualSlices(u8, wire[head_len..][0..rep.bits.len], rep.bits);
                    const ps = ps_str orelse "0";
                    const ps_n = proto.parseU64Fast(ps) orelse return error.TestUnexpectedResult;
                    try std.testing.expectEqual(std.math.cast(u32, ps_n) orelse return error.TestUnexpectedResult, rep.piece_size);
                    // Fixed indices preserve corpus field mapping; verify `hasPiece` vs oracle.
                    for ([_]u32{ 0, 7, 8, 15, 63, std.math.maxInt(u32) }) |idx| {
                        for ([_]u32{ 0, 16, 4096, 8192, rep.piece_size }) |local_ps| {
                            try std.testing.expectEqual(
                                refHasPiece(rep.bits, rep.piece_size, idx, local_ps),
                                rep.hasPiece(idx, local_ps),
                            );
                        }
                    }
                } else |_| {}
            } else |_| {}
        }
    }

    // `/data` fixed-buffer leg (`fetchRangeInto`): runs on all inputs.
    {
        var dest_fds: [2]c_int = undefined;
        defer sys.close(dest_fds[1]);
        if (stageWire(wire, &dest_fds)) {
            var dest_head_buf: [8192]u8 = undefined;
            var dest_head_len: usize = 0;
            var dest_total: usize = 0;
            if (readHeadFull(std.testing.io, dest_fds[1], &dest_head_buf, &dest_head_len, &dest_total)) |_| {
                const dest_head = dest_head_buf[0..dest_head_len];
                // Verify `checkRangeReply` against independent oracle.
                {
                    const start = smith.value(u64);
                    const extra = smith.value(u64) % 256;
                    const end = start +| extra;
                    if (checkRangeReply(dest_head, start, end)) |_| {
                        try refCheckRangeReply(dest_head, start, end);
                    } else |err| {
                        try std.testing.expectError(err, refCheckRangeReply(dest_head, start, end));
                    }
                }
                const status_end = std.mem.find(u8, dest_head, "\r\n") orelse return;
                try std.testing.expectEqual(
                    proto.Testing.httpStatusIs(dest_head[0..status_end], 200),
                    proto.httpStatusIs(dest_head[0..status_end], 200),
                );
                try std.testing.expectEqual(
                    proto.Testing.httpStatusIs(dest_head[0..status_end], 206),
                    proto.httpStatusIs(dest_head[0..status_end], 206),
                );
                try std.testing.expectEqual(
                    proto.Testing.httpStatusIs(dest_head[0..status_end], 404),
                    proto.httpStatusIs(dest_head[0..status_end], 404),
                );
                const dest_status = proto.httpStatusCode(dest_head[0..status_end]);
                const status_ok = dest_status == 200 or dest_status == 206;
                const dest_cl_str = proto.headerGet(dest_head, "Content-Length") orelse "0";
                const dest_want: ?usize = if (proto.parseU64Fast(dest_cl_str)) |n| std.math.cast(usize, n) else null;

                var dest_buf: [64]u8 = undefined;
                const dest_len: usize = @intCast(smith.value(usize) % (dest_buf.len + 1));
                const dest_call = finishBodyAlloc(gpa, std.testing.io, dest_fds[1], &dest_head_buf, dest_head_len, dest_total, dest_buf[0..dest_len], null);
                if (!status_ok) {
                    try std.testing.expectError(error.HttpStatus, dest_call);
                    return;
                }
                const want = dest_want orelse {
                    try std.testing.expectError(error.BadContentLength, dest_call);
                    return;
                };
                if (dest_len != want) {
                    // Mismatched destination refuses before reading body bytes.
                    try std.testing.expectError(error.LengthMismatch, dest_call);
                    return;
                }
                _ = dest_call catch |err| switch (err) {
                    error.ReadIncomplete => {
                        // EOF before Content-Length must fail `ReadIncomplete`.
                        try std.testing.expect(wire.len - dest_head_len < want);
                        return;
                    },
                    else => return err,
                };
                try std.testing.expect(wire.len - dest_head_len >= want);
                try std.testing.expectEqualSlices(u8, wire[dest_head_len..][0..want], dest_buf[0..want]);
            } else |_| {}
        }
    }
}

test "fuzz peer reply parsing accepts well-formed replies and fails closed" {
    try std.testing.fuzz({}, fuzzHaveReplyOne, .{ .corpus = &fuzz_reply_corpus });
}

const fuzz_request_psk = "fuzz-psk";

const seed_req_have_ok = fuzzcorpus.entry("GET /have?path=gguf%2Fmodel.gguf HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-1023\r\n\r\n");
const seed_req_traversal = fuzzcorpus.entry("GET /data?path=..%2F..%2Fetc%2Fpasswd HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_wrong_auth = fuzzcorpus.entry("POST /ping HTTP/1.1\r\nauthorization: BEARER wrong\r\n\r\n");
const seed_req_max_range = fuzzcorpus.entry("GET /data?path=a HTTP/1.1\r\nAuthorization: Bearer fuzz-psk \r\nRange: bytes=18446744073709551615-\r\n\r\n");
const seed_req_control_path = fuzzcorpus.entry("GET /have?path=%00%1b%5b0m HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_c1_path = fuzzcorpus.entry("GET /have?path=a%C2%9Bb.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_line_sep_path = fuzzcorpus.entry("GET /have?path=a%E2%80%A8ERROR.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_bidi_path = fuzzcorpus.entry("GET /have?path=a%E2%80%AEgnp.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_zwsp_path = fuzzcorpus.entry("GET /have?path=a%E2%80%8B.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_vs_path = fuzzcorpus.entry("GET /have?path=a%EF%B8%8F.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_shy_path = fuzzcorpus.entry("GET /have?path=a%C2%AD.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_vs17_path = fuzzcorpus.entry("GET /have?path=a%F3%A0%84%80.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_fvs4_path = fuzzcorpus.entry("GET /have?path=a%E1%A0%8F.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_shorthand_path = fuzzcorpus.entry("GET /have?path=a%F0%9B%B2%A0.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_inverted_range = fuzzcorpus.entry("GET /data?path=x HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=10-5\r\n\r\n");
const seed_req_no_path = fuzzcorpus.entry("GET /have HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_req_c1_csi_path = fuzzcorpus.entry("GET /have?path=%C2%9B%5b0m HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");

const fuzz_request_corpus = [_][]const u8{
    &seed_req_have_ok,
    &seed_req_traversal,
    &seed_req_wrong_auth,
    &seed_req_max_range,
    &seed_req_control_path,
    &seed_req_c1_path,
    &seed_req_line_sep_path,
    &seed_req_bidi_path,
    &seed_req_zwsp_path,
    &seed_req_vs_path,
    &seed_req_shy_path,
    &seed_req_vs17_path,
    &seed_req_fvs4_path,
    &seed_req_shorthand_path,
    &seed_req_inverted_range,
    &seed_req_no_path,
    &seed_req_c1_csi_path,
};

fn refBearerOk(got: []const u8, want: []const u8) bool {
    const prefix: []const u8 = "Bearer ";
    if (got.len < prefix.len) return false;
    for (prefix, 0..) |p, i| {
        if (std.ascii.toLower(got[i]) != std.ascii.toLower(p)) return false;
    }
    const token = std.mem.trim(u8, got[prefix.len..], " \t");
    var ha: [32]u8 = undefined;
    var hb: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &ha, .{});
    std.crypto.hash.sha2.Sha256.hash(want, &hb, .{});
    return std.crypto.timing_safe.eql([32]u8, ha, hb);
}

fn refRelOk(rel: []const u8) bool {
    if (rel.len == 0 or rel[0] == '/') return false;
    var seg_start: usize = 0;
    var i: usize = 0;
    while (i <= rel.len) : (i += 1) {
        if (i != rel.len and rel[i] != '/') {
            const ch = rel[i];
            if (ch < 0x20 or ch == 0x7f) return false;
            // Oracle via public `containsControl` on the 1-byte tail (covers
            // C1/Default_Ignorable incl. VS/tags/soft hyphen; truncated
            // prefixes correctly read as non-controls).
            if (proto.containsControl(rel[i..])) return false;
            continue;
        }
        const seg = rel[seg_start..i];
        if (seg.len == 0) return false;
        if (seg[0] == '.' and (seg.len == 1 or (seg.len == 2 and seg[1] == '.'))) return false;
        seg_start = i + 1;
    }
    return true;
}

fn fuzzRequestHeadOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var wire_buf: [2048]u8 = undefined;
    const head = wire_buf[0..smith.slice(&wire_buf)];
    const line_end = std.mem.find(u8, head, "\r\n") orelse return;
    const line = head[0..line_end];
    var it = std.mem.splitScalar(u8, line, ' ');
    const method = it.next() orelse return;
    const target = it.next() orelse return;
    if (!std.mem.eql(u8, method, "GET")) return;
    const auth_h, const range_h = proto.headerGet2(head, "Authorization", "Range");
    const auth = auth_h orelse return;
    const authed = proto.bearerOk(auth, fuzz_request_psk);
    try std.testing.expectEqual(refBearerOk(auth, fuzz_request_psk), authed);
    if (!authed) return;

    var tok_buf: [128]u8 = undefined;
    const tok = tok_buf[0..smith.slice(&tok_buf)];
    var form_buf: ["Bearer ".len + tok_buf.len]u8 = undefined;
    const formed = std.mem.print(&form_buf, "Bearer {s}", .{tok}) catch return;
    const trimmed = std.mem.trim(u8, tok, " \t");
    try std.testing.expectEqual(std.mem.eql(u8, trimmed, tok), proto.bearerOk(formed, tok));
    try std.testing.expectEqual(refBearerOk(formed, tok), proto.bearerOk(formed, tok));

    const path = proto.pathOnly(target);
    if (!std.mem.eql(u8, path, "/have") and !std.mem.eql(u8, path, "/data")) return;
    var rel_buf: [4096]u8 = undefined;
    const q = proto.queryGet(target, "path") orelse return;
    const rel = proto.urlDecode(&rel_buf, q) catch return;
    try std.testing.expect(rel.len <= q.len);
    const routed_ok = proto.relOk(rel);
    try std.testing.expectEqual(refRelOk(rel), routed_ok);
    if (!routed_ok) return;
    if (path[1] != 'd') return;
    const rh = range_h orelse return;
    const rg = proto.parseRange(rh) orelse return;
    try std.testing.expect(rg.start <= rg.end);
    var canon: [64]u8 = undefined;
    const canon_s = std.mem.print(&canon, "bytes={d}-{d}", .{ rg.start, rg.end }) catch return;
    const rt = proto.parseRange(canon_s) orelse return error.RangeRoundTripFailed;
    try std.testing.expectEqual(rg.start, rt.start);
    try std.testing.expectEqual(rg.end, rt.end);
}

test "fuzz request head parsing pipeline gates auth paths and ranges" {
    try std.testing.fuzz({}, fuzzRequestHeadOne, .{ .corpus = &fuzz_request_corpus });
}

// Drives real `handleConn` over a socketpair to verify full routing order
// (auth -> method -> route -> path -> Range), headers, and status counters.

const seed_serve_ping_ok = fuzzcorpus.entry("GET /ping HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_serve_post_ping = fuzzcorpus.entry("POST /ping HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_serve_post_unauthed = fuzzcorpus.entry("POST /ping HTTP/1.1\r\n\r\n");
const seed_serve_no_target = fuzzcorpus.entry("HELP\r\n\r\n");
const seed_serve_unterminated = fuzzcorpus.entry("GET /have?path=a HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n");
const seed_serve_ping_unauthed = fuzzcorpus.entry("GET /ping HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n");
const seed_serve_unknown_route = fuzzcorpus.entry("GET /nope?path=x HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_serve_bad_escape = fuzzcorpus.entry("GET /have?path=%zz HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_serve_data_no_range = fuzzcorpus.entry("GET /data?path=a.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_serve_data_bad_range = fuzzcorpus.entry("GET /data?path=a.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=x-\r\n\r\n");
const seed_serve_data_no_path = fuzzcorpus.entry("GET /data HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-0\r\n\r\n");
const seed_serve_empty_path = fuzzcorpus.entry("GET /have?path= HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_serve_cluster_path = fuzzcorpus.entry("GET /have?path=.cluster%2Fspark1.json HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const fuzz_serve_corpus = [_][]const u8{
    &seed_req_have_ok,
    &seed_req_traversal,
    &seed_req_wrong_auth,
    &seed_req_control_path,
    &seed_req_c1_path,
    &seed_req_c1_csi_path,
    &seed_req_line_sep_path,
    &seed_req_max_range,
    &seed_req_inverted_range,
    &seed_req_no_path,
    &seed_serve_ping_ok,
    &seed_serve_post_ping,
    &seed_serve_post_unauthed,
    &seed_serve_no_target,
    &seed_serve_unterminated,
    &seed_serve_ping_unauthed,
    &seed_serve_unknown_route,
    &seed_serve_bad_escape,
    &seed_serve_data_no_range,
    &seed_serve_data_bad_range,
    &seed_serve_data_no_path,
    &seed_serve_empty_path,
    &seed_serve_cluster_path,
};

/// `handleConn` outcome classes on an absent-origin fixture (`dropped` =
/// unterminated or targetless head -> silent close + `http_malformed`).
const ServeClass = enum { dropped, unauthorized, method_not_allowed, ping_ok, no_route, bad_path, bad_range, miss };

/// Independent oracle of `handleConn`'s decision order up to `\r\n\r\n`.
fn classifyServedHead(head: []const u8) ServeClass {
    const done = std.mem.find(u8, head, "\r\n\r\n") orelse return .dropped;
    const served = head[0 .. done + 4];
    const line_end = std.mem.find(u8, served, "\r\n") orelse return .dropped;
    var it = std.mem.splitScalar(u8, served[0..line_end], ' ');
    const method = it.next() orelse return .dropped;
    const target = it.next() orelse return .dropped;
    const auth_h, const range_h, const cl_h = proto.headerGet3(served, "Authorization", "Range", "Content-Length");
    const auth = auth_h orelse "";
    if (!proto.bearerOk(auth, fuzz_request_psk)) return .unauthorized;
    if (!std.mem.eql(u8, method, "GET")) return .method_not_allowed;
    const version = it.next() orelse return .bad_path;
    if (target.len == 0 or
        (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) or
        it.next() != null) return .bad_path;
    if (cl_h) |length| {
        if (proto.Testing.digitsU64(length) == null) return .bad_path;
    }
    const path = proto.pathOnly(target);
    if (std.mem.eql(u8, path, "/ping")) return .ping_ok;
    const is_have = std.mem.eql(u8, path, "/have");
    const is_data = std.mem.eql(u8, path, "/data");
    if (!is_have and !is_data) return .no_route;
    var rel_buf: [4096]u8 = undefined;
    const q = proto.queryGet(target, "path") orelse return .bad_path;
    const rel = proto.urlDecode(&rel_buf, q) catch return .bad_path;
    if (!proto.relOk(rel)) return .bad_path;
    if (proto.relIsCluster(rel)) return .miss;
    if (is_data) {
        const rh = range_h orelse return .bad_range;
        _ = proto.parseRange(rh) orelse return .bad_range;
    }
    // Routed requests stop at statOrigin's ENOENT in the fixture below
    // and answer the healthy-miss 404.
    return .miss;
}

/// Shared single-connection assertion against `classifyServedHead` for fuzz and mutation tests.
fn serveConnCheck(head: []const u8) anyerror!void {
    const want = classifyServedHead(head);

    const gpa = std.testing.allocator;
    // Absent origin/cache: routed requests stop at ENOENT without disk I/O.
    var st = store_mod.Store.init(gpa, std.testing.io, "/modelfs-fuzz-absent-origin", "/modelfs-fuzz-absent-cache", 16);
    defer st.deinit();
    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = fuzz_request_psk, .store = &st };

    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return;
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);
    if (sys.writeAll(fds[0], head) < 0) return;
    // Close write half so unterminated heads hit EOF immediately instead of timing out.
    _ = c.shutdown(fds[0], c.SHUT_WR);

    // Expected-path warnings (401 source lines, 502 traces) stay off the
    // runner's stderr, like the sibling fault-tolerance tests.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const malformed_before = st.stats.http_malformed.load(.monotonic);
    const unauthorized_before = st.stats.http_unauthorized.load(.monotonic);
    // Match `acceptLoop`'s inflight claim so `handleConn`'s release balances.
    _ = srv.http_inflight.fetchAdd(1, .monotonic);

    handleConn(&srv, fds[1], std.mem.zeroes(c.struct_sockaddr_in));
    fds[1] = -1;

    var rbuf: [512]u8 = undefined;
    var got_len: usize = 0;
    while (got_len < rbuf.len) {
        const r = c.recv(fds[0], &rbuf[got_len], rbuf.len - got_len, c.MSG_DONTWAIT);
        if (r <= 0) break;
        got_len += @intCast(r);
    }
    const got = rbuf[0..got_len];

    try std.testing.expectEqual(
        @as(u64, @intFromBool(want == .dropped or want == .bad_path or want == .bad_range)),
        st.stats.http_malformed.load(.monotonic) - malformed_before,
    );
    try std.testing.expectEqual(
        @as(u64, @intFromBool(want == .unauthorized)),
        st.stats.http_unauthorized.load(.monotonic) - unauthorized_before,
    );

    if (want == .dropped) {
        // An unroutable head earns silence: nothing a scanner can learn from.
        try std.testing.expectEqual(@as(usize, 0), got.len);
        return;
    }
    try std.testing.expect(got.len > 0);
    // Header block must terminate before any body bytes (/ping's "ok").
    try std.testing.expect(std.mem.find(u8, got, "\r\n\r\n") != null);
    switch (want) {
        .dropped => unreachable,
        .method_not_allowed => try std.testing.expectEqualStrings(
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            got,
        ),
        .unauthorized => try std.testing.expectEqualStrings(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            got,
        ),
        .ping_ok => try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            got,
        ),
        .no_route, .miss => {
            try std.testing.expectEqualStrings(
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                got,
            );
        },
        .bad_path, .bad_range => {
            try std.testing.expectEqualStrings(
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                got,
            );
        },
    }
}

fn fuzzServeConnOne(_: void, smith: *std.testing.Smith) anyerror!void {
    var wire_buf: [2048]u8 = undefined;
    try serveConnCheck(wire_buf[0..smith.slice(&wire_buf)]);
}

test "fuzz server conn answers every head per the routing contract" {
    try std.testing.fuzz({}, fuzzServeConnOne, .{ .corpus = &fuzz_serve_corpus });
}

test "fuzz server conn contract holds for mutated corpus heads" {
    // Deterministic mutation drill for regular `zig build test` (runs corpus mutations).
    var prng = std.Random.DefaultPrng.init(20260826);
    const rand = prng.random();
    const specials = "\r\n ?=&%.00";
    var buf: [2048]u8 = undefined;
    for (0..5_000) |_| {
        const base = fuzz_serve_corpus[rand.uintLessThan(usize, fuzz_serve_corpus.len)];
        const take = 1 + rand.uintLessThan(usize, @min(base.len + 24, buf.len));
        const n = @min(take, base.len);
        @memcpy(buf[0..n], base[0..n]);
        // Extending past the seed stages pipelined noise behind the blank
        // line; truncating cuts anywhere, including mid-escape or mid-CRLF.
        @memset(buf[n..take], 'A');
        const flips = rand.uintLessThan(usize, 6);
        for (0..flips) |_| {
            const p = rand.uintLessThan(usize, take);
            switch (rand.intRangeAtMost(u8, 0, 2)) {
                0 => buf[p] = rand.int(u8),
                1 => buf[p] = specials[rand.uintLessThan(usize, specials.len)],
                else => {},
            }
        }
        try serveConnCheck(buf[0..take]);
    }
}

// Live-origin socketpair harness (48-byte model, 0-byte file, dir) fuzzing
// `handleConn` + `serveData`/`serveHave` range clamping, hydration, and bodies.

/// The fixture model's bytes: distinct per position so any off-by-one in the
/// range clamp or the streaming offsets shows up as a body mismatch.
const data_file_size: u64 = 48;
const data_pattern: [data_file_size]u8 = blk: {
    var p: [data_file_size]u8 = undefined;
    for (&p, 0..) |*b, i| b.* = @truncate(i * 7 + 3);
    break :blk p;
};

const DataKind = enum { file48, file0, dir, absent };

fn dataKindOf(rel: []const u8) DataKind {
    if (std.mem.eql(u8, rel, "m.bin")) return .file48;
    if (std.mem.eql(u8, rel, "empty.bin")) return .file0;
    if (std.mem.eql(u8, rel, "d.gguf")) return .dir;
    return .absent;
}

const DataClass = union(enum) {
    dropped,
    method_not_allowed,
    unauthorized,
    ping_ok,
    no_route,
    bad_path,
    bad_range,
    /// Absent paths and non-regular files answer one identical 404, on
    /// /have and /data alike.
    not_found,
    have_bits: struct { bits_bytes: usize, nbits: u32 },
    not_satisfiable: u64,
    partial: struct { start: u64, end: u64 },
};

/// Pure oracle of `handleConn` + `serveData`/`serveHave` over `DataFixture`
/// (`Range` checked before origin kind, so missing Range on absent path -> 400).
fn classifyDataHead(head: []const u8) DataClass {
    const done = std.mem.find(u8, head, "\r\n\r\n") orelse return .dropped;
    const served = head[0 .. done + 4];
    const line_end = std.mem.find(u8, served, "\r\n") orelse return .dropped;
    var it = std.mem.splitScalar(u8, served[0..line_end], ' ');
    const method = it.next().?;
    const target = it.next() orelse return .dropped;
    const auth_h, const range_h, const cl_h = proto.headerGet3(served, "Authorization", "Range", "Content-Length");
    const auth = auth_h orelse "";
    if (!proto.bearerOk(auth, fuzz_request_psk)) return .unauthorized;
    if (!std.mem.eql(u8, method, "GET")) return .method_not_allowed;
    const version = it.next() orelse return .bad_path;
    if (target.len == 0 or
        (!std.mem.eql(u8, version, "HTTP/1.1") and !std.mem.eql(u8, version, "HTTP/1.0")) or
        it.next() != null) return .bad_path;
    if (cl_h) |length| {
        if (proto.Testing.digitsU64(length) == null) return .bad_path;
    }
    const path = proto.pathOnly(target);
    if (std.mem.eql(u8, path, "/ping")) return .ping_ok;
    const is_have = std.mem.eql(u8, path, "/have");
    const is_data = std.mem.eql(u8, path, "/data");
    if (!is_have and !is_data) return .no_route;
    var rel_buf: [4096]u8 = undefined;
    const q = proto.queryGet(target, "path") orelse return .bad_path;
    const rel = proto.urlDecode(&rel_buf, q) catch return .bad_path;
    if (!proto.relOk(rel)) return .bad_path;
    if (proto.relIsCluster(rel)) return .not_found;
    if (is_data) {
        const rh = range_h orelse return .bad_range;
        const rg = proto.parseRange(rh) orelse return .bad_range;
        return switch (dataKindOf(rel)) {
            .dir, .absent => .not_found,
            .file48 => if (rg.start >= data_file_size)
                .{ .not_satisfiable = data_file_size }
            else
                .{ .partial = .{ .start = rg.start, .end = @min(rg.end, data_file_size - 1) } },
            // size 0: every start satisfies start >= size, so every range is 416
            .file0 => .{ .not_satisfiable = 0 },
        };
    }
    return switch (dataKindOf(rel)) {
        .file48 => .{ .have_bits = .{ .bits_bytes = 1, .nbits = 3 } },
        .file0 => .{ .have_bits = .{ .bits_bytes = 0, .nbits = 0 } },
        .dir, .absent => .not_found,
    };
}

/// Mask of trailing unused bitmap pad bits (must stay 0 to avoid heap info leak).
fn havePadMask(nbits: usize) u8 {
    const rem = nbits % 8;
    return if (rem == 0) 0xFF else ~((@as(u8, 1) << @intCast(rem)) - 1);
}

const DataFixture = struct {
    gpa: std.mem.Allocator,
    origin_buf: [128]u8 = undefined,
    origin_len: usize = 0,
    cache_buf: [128]u8 = undefined,
    cache_len: usize = 0,
    st: store_mod.Store = undefined,
    srv: Server = undefined,

    fn create(gpa: std.mem.Allocator) !*DataFixture {
        const f = try gpa.create(DataFixture);
        errdefer gpa.destroy(f);
        f.* = .{ .gpa = gpa };
        const od = try sys.scratchDir(&f.origin_buf, "modelfs-fzdata-o");
        f.origin_len = od.len;
        errdefer sys.deleteTree(std.testing.io, od);
        const cd = try sys.scratchDir(&f.cache_buf, "modelfs-fzdata-c");
        f.cache_len = cd.len;
        errdefer sys.deleteTree(std.testing.io, cd);
        var zbuf: [192]u8 = undefined;
        var pbuf: [192]u8 = undefined;
        const mp = try std.mem.print(&zbuf, "{s}/m.bin", .{od});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&pbuf, mp), &data_pattern));
        const ep = try std.mem.print(&zbuf, "{s}/empty.bin", .{od});
        try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&pbuf, ep), ""));
        const dp = try std.mem.print(&zbuf, "{s}/d.gguf", .{od});
        try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(dp, 0o755));
        // Slices handed to Store must point at the heap copy: the local f
        // dies at return, its buffers do not survive the move.
        f.st = store_mod.Store.init(gpa, std.testing.io, od, cd, 16);
        errdefer f.st.deinit();
        try std.testing.expectEqual(@as(i32, 0), f.st.ensureLayout());
        f.srv = .{ .gpa = gpa, .io = std.testing.io, .psk = fuzz_request_psk, .store = &f.st };
        return f;
    }

    fn destroy(self: *DataFixture) void {
        self.st.deinit();
        sys.deleteTree(std.testing.io, self.origin());
        sys.deleteTree(std.testing.io, self.cache());
        self.gpa.destroy(self);
    }

    fn origin(self: *DataFixture) []const u8 {
        return self.origin_buf[0..self.origin_len];
    }

    fn cache(self: *DataFixture) []const u8 {
        return self.cache_buf[0..self.cache_len];
    }
};

/// Runs one request against `DataFixture` and asserts reply vs `classifyDataHead`
/// (origin-only invariant holds even as cache state evolves across requests).
fn serveDataCheck(f: *DataFixture, head: []const u8) anyerror!void {
    const want = classifyDataHead(head);

    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return;
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);
    if (sys.writeAll(fds[0], head) < 0) return;
    _ = c.shutdown(fds[0], c.SHUT_WR);

    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const malformed_before = f.st.stats.http_malformed.load(.monotonic);
    const unauthorized_before = f.st.stats.http_unauthorized.load(.monotonic);
    _ = f.srv.http_inflight.fetchAdd(1, .monotonic);

    handleConn(&f.srv, fds[1], std.mem.zeroes(c.struct_sockaddr_in));
    fds[1] = -1;

    var rbuf: [2048]u8 = undefined;
    var got_len: usize = 0;
    while (got_len < rbuf.len) {
        const r = c.recv(fds[0], &rbuf[got_len], rbuf.len - got_len, c.MSG_DONTWAIT);
        if (r <= 0) break;
        got_len += @intCast(r);
    }
    const got = rbuf[0..got_len];

    try std.testing.expectEqual(
        @as(u64, @intFromBool(want == .dropped or want == .bad_path or want == .bad_range)),
        f.st.stats.http_malformed.load(.monotonic) - malformed_before,
    );
    try std.testing.expectEqual(
        @as(u64, @intFromBool(want == .unauthorized)),
        f.st.stats.http_unauthorized.load(.monotonic) - unauthorized_before,
    );

    if (want == .dropped) {
        try std.testing.expectEqual(@as(usize, 0), got.len);
        return;
    }
    try std.testing.expect(got.len > 0);
    const body_at = std.mem.find(u8, got, "\r\n\r\n") orelse return error.NoHeaderEnd;
    const rep_head = got[0..body_at];
    const body = got[body_at + 4 ..];

    switch (want) {
        .dropped => unreachable,
        .method_not_allowed => try std.testing.expectEqualStrings(
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            got,
        ),
        .unauthorized => try std.testing.expectEqualStrings(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            got,
        ),
        .ping_ok => try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            got,
        ),
        .no_route, .not_found => try std.testing.expectEqualStrings(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            got,
        ),
        .bad_path, .bad_range => try std.testing.expectEqualStrings(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            got,
        ),
        .not_satisfiable => |size| {
            var xbuf: [160]u8 = undefined;
            const x = try std.mem.print(&xbuf, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{size});
            try std.testing.expectEqualStrings(x, got);
        },
        .partial => |pr| {
            const want_len: u64 = pr.end - pr.start + 1;
            try std.testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 206 Partial Content\r\n"));
            var crbuf: [96]u8 = undefined;
            const cr = try std.mem.print(&crbuf, "bytes {d}-{d}/{d}", .{ pr.start, pr.end, data_file_size });
            const cr_h, const cl_h = proto.headerGet2(rep_head, "Content-Range", "Content-Length");
            try std.testing.expectEqualStrings(cr, cr_h orelse return error.NoContentRange);
            const cl_str = cl_h orelse return error.NoContentLength;
            try std.testing.expectEqual(want_len, proto.parseU64Fast(cl_str) orelse return error.BadContentLength);
            try std.testing.expectEqual(want_len, @as(u64, body.len));
            try std.testing.expectEqualSlices(u8, data_pattern[pr.start..][0..want_len], body);
        },
        .have_bits => |hb| {
            try std.testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            const ps_h, const cl_h = proto.headerGet2(rep_head, "X-Piece-Size", "Content-Length");
            try std.testing.expectEqualStrings("16", ps_h orelse return error.NoPieceSize);
            const cl_str = cl_h orelse return error.NoContentLength;
            try std.testing.expectEqual(hb.bits_bytes, std.math.cast(usize, proto.parseU64Fast(cl_str) orelse return error.BadContentLength) orelse return error.BadContentLength);
            try std.testing.expectEqual(hb.bits_bytes, body.len);
            const mask = havePadMask(hb.nbits);
            for (body) |b| try std.testing.expect(b & mask == 0);
        },
    }
}

const seed_data_full = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-47\r\n\r\n");
const seed_data_piece = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=16-31\r\n\r\n");
const seed_data_last_byte = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=47-47\r\n\r\n");
const seed_data_clamp = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=32-9999\r\n\r\n");
const seed_data_open = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=24-\r\n\r\n");
const seed_data_maxend = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-18446744073709551615\r\n\r\n");
const seed_data_416_eof = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=48-\r\n\r\n");
const seed_data_empty_416 = fuzzcorpus.entry("GET /data?path=empty.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-0\r\n\r\n");
const seed_data_dir = fuzzcorpus.entry("GET /data?path=d.gguf HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-7\r\n\r\n");
const seed_data_absent = fuzzcorpus.entry("GET /data?path=nope.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-7\r\n\r\n");
const seed_data_no_range = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_data_bad_range = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=x-\r\n\r\n");
const seed_data_inverted = fuzzcorpus.entry("GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=10-5\r\n\r\n");
const seed_data_escape = fuzzcorpus.entry("GET /data?path=%zz HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-1\r\n\r\n");
const seed_data_traversal = fuzzcorpus.entry("GET /data?path=..%2Fsecret HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-1\r\n\r\n");
const seed_have_cached = fuzzcorpus.entry("GET /have?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const seed_have_empty = fuzzcorpus.entry("GET /have?path=empty.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\n\r\n");
const fuzz_data_corpus = [_][]const u8{
    &seed_data_full,
    &seed_data_piece,
    &seed_data_last_byte,
    &seed_data_clamp,
    &seed_data_open,
    &seed_data_maxend,
    &seed_data_416_eof,
    &seed_data_empty_416,
    &seed_data_dir,
    &seed_data_absent,
    &seed_data_no_range,
    &seed_data_bad_range,
    &seed_data_inverted,
    &seed_data_escape,
    &seed_data_traversal,
    &seed_have_cached,
    &seed_have_empty,
    // Shapes shared with the routing harness above: same input, now with a
    // live origin behind the server.
    &seed_req_have_ok,
    &seed_req_traversal,
    &seed_req_control_path,
    &seed_serve_ping_ok,
    &seed_serve_post_ping,
    &seed_serve_unterminated,
    &seed_serve_ping_unauthed,
    &seed_serve_unknown_route,
    &seed_serve_cluster_path,
};

fn fuzzServeDataOne(fixture: *DataFixture, smith: *std.testing.Smith) anyerror!void {
    var wire_buf: [2048]u8 = undefined;
    try serveDataCheck(fixture, wire_buf[0..smith.slice(&wire_buf)]);
}

test "fuzz data path serves attacker ranges within the published contract" {
    const gpa = std.testing.allocator;
    const fixture = try DataFixture.create(gpa);
    defer fixture.destroy();
    try std.testing.fuzz(fixture, fuzzServeDataOne, .{ .corpus = &fuzz_data_corpus });
}

test "fuzz data path contract holds for mutated corpus heads" {
    // Deterministic mutation drill over `DataFixture` as cache state evolves.
    const gpa = std.testing.allocator;
    const fixture = try DataFixture.create(gpa);
    defer fixture.destroy();
    var prng = std.Random.DefaultPrng.init(20260827);
    const rand = prng.random();
    const specials = "\r\n ?=&%.-09";
    var buf: [2048]u8 = undefined;
    for (0..2_500) |_| {
        const base = fuzz_data_corpus[rand.uintLessThan(usize, fuzz_data_corpus.len)];
        const take = 1 + rand.uintLessThan(usize, @min(base.len + 24, buf.len));
        const n = @min(take, base.len);
        @memcpy(buf[0..n], base[0..n]);
        @memset(buf[n..take], 'A');
        const flips = rand.uintLessThan(usize, 6);
        for (0..flips) |_| {
            const p = rand.uintLessThan(usize, take);
            switch (rand.intRangeAtMost(u8, 0, 2)) {
                0 => buf[p] = rand.int(u8),
                1 => buf[p] = specials[rand.uintLessThan(usize, specials.len)],
                else => {},
            }
        }
        try serveDataCheck(fixture, buf[0..take]);
    }
}

test "peer range units are case-insensitive in requests and replies" {
    const gpa = std.testing.allocator;
    const fixture = try DataFixture.create(gpa);
    defer fixture.destroy();

    for ([_][]const u8{ "bytes", "BYTES", "Bytes", "bYtEs" }) |unit| {
        var req_buf: [256]u8 = undefined;
        const req = try std.mem.print(&req_buf, "GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: {s}=0-15\r\n\r\n", .{unit});
        try std.testing.expectEqual(@as(i32, 0), try serveDataCheckOk(&fixture.srv, req));
    }

    for ([_][]const u8{ "bytes", "BYTES", "Bytes", "bYtEs" }) |unit| {
        var reply_buf: [256]u8 = undefined;
        const wire = try std.mem.print(&reply_buf, "HTTP/1.1 206 Partial Content\r\nContent-Range: {s} 16-23/32\r\nContent-Length: 8\r\nConnection: close\r\n\r\nABCDEFGH", .{unit});
        const pair = try responsePair(wire);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        var out: [8]u8 = undefined;
        const body = try readRangeBodyAllocDeadline(gpa, std.testing.io, pair[1], 16, 23, &out, null);
        try std.testing.expectEqualStrings("ABCDEFGH", body);
    }
}

test "serveData verifies cached pieces against their trusted digest before streaming" {
    const gpa = std.testing.allocator;
    const fixture = try DataFixture.create(gpa);
    defer fixture.destroy();

    // Fill piece 0 from origin, recording its digest at admit (the serving
    // node's trust reference).
    const file = try fixture.st.get("m.bin", data_file_size, sys.monoSec(std.testing.io));
    defer fixture.st.releaseFile(file);
    var pbuf: [16]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 16), fixture.st.originPread("m.bin", &pbuf, 0));
    var h: [piece.digest_len]u8 = undefined;
    piece.digest(&pbuf, &h);
    try std.testing.expectEqual(@as(u32, 16), (try fixture.st.beginFill(file, 0, sys.monoSec(std.testing.io))).len);
    try std.testing.expectEqual(@as(i32, 0), fixture.st.completeFill(file, 0, &pbuf, h, sys.monoSec(std.testing.io)));

    // Intact bytes verify and stream normally (206, body equals origin bytes).
    try std.testing.expectEqual(@as(i32, 0), serveDataCheckOk(&fixture.srv, "GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-15\r\n\r\n"));

    // Corrupt the cached bytes on disk (a crashed punch, bit rot, or local
    // tamper: the bitfield still claims the piece filled).
    var zb: [256]u8 = undefined;
    var tb: [256]u8 = undefined;
    const dp = try std.mem.print(&tb, "{s}/data/m.bin", .{fixture.cache()});
    const z = try sys.toZ(&zb, dp);
    const cfd = sys.open(z, c.O_WRONLY, 0);
    try std.testing.expect(cfd >= 0);
    defer sys.close(cfd);
    const junk: [16]u8 = @splat(0xAA);
    try std.testing.expectEqual(@as(isize, 16), sys.pwriteAll(cfd, &junk, 0));

    // Refuse before 206, bump `serve_verify_fail`, and clear mark for origin refill.
    const before = fixture.st.stats.serve_verify_fail.load(.monotonic);
    const head = "GET /data?path=m.bin HTTP/1.1\r\nAuthorization: Bearer fuzz-psk\r\nRange: bytes=0-15\r\n\r\n";
    var rbuf: [256]u8 = undefined;
    const got = try stageRequest(&fixture.srv, head, &rbuf);
    try std.testing.expectEqualStrings("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", got);
    try std.testing.expectEqual(before + 1, fixture.st.stats.serve_verify_fail.load(.monotonic));
    // Self-heal: the refused piece's mark is cleared for an origin refill.
    file.mu.lockUncancelable(std.testing.io);
    const healed = !file.bits.get(0);
    file.mu.unlock(std.testing.io);
    try std.testing.expect(healed);
}

/// One-shot /data request against the fixture server, asserting a 206 whose
/// body matches the origin bytes. Returns the handleConn status.
fn serveDataCheckOk(srv: *Server, head: []const u8) !i32 {
    var rbuf: [4096]u8 = undefined;
    const got = try stageRequest(srv, head, &rbuf);
    try std.testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 206 Partial Content\r\n"));
    const body_at = std.mem.find(u8, got, "\r\n\r\n") orelse return error.NoHeaderEnd;
    const body = got[body_at + 4 ..];
    try std.testing.expectEqual(@as(usize, 16), body.len);
    try std.testing.expectEqualSlices(u8, data_pattern[0..16], body);
    return 0;
}

test "RangeScratch allocates zero buffers when cached and one buffer across multi-piece hydration" {
    const CountingAlloc = struct {
        backing: std.mem.Allocator,
        allocs: usize = 0,

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            } };
        }

        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.allocs += 1;
            return self.backing.rawAlloc(len, alignment, ret_addr);
        }

        fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(memory, alignment, new_len, ret_addr);
        }

        fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
        }

        fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, alignment, ret_addr);
        }
    };

    const gpa = std.testing.allocator;
    const piece_size: u32 = 1024;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-scratch-alloc");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-scratch-alloc");
    defer sys.deleteTree(std.testing.io, cache_d);

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try sys.joinZ(&pbuf, origin_d, "multi.bin");
    var content: [piece_size * 3]u8 = undefined;
    for (&content, 0..) |*b, i| b.* = @truncate(i);
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, &content));

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, piece_size);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = "s", .store = &st };
    const file = try st.get("multi.bin", content.len, 1_000);
    defer st.releaseFile(file);

    var fds: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);

    // Cold 3-piece range on file 1: populates 1 pooled hydration buffer in st
    // (0 allocations on srv.gpa, 1 piece-sized allocation on st.gpa).
    var ca_cold1_srv = CountingAlloc{ .backing = gpa };
    var ca_cold1_st = CountingAlloc{ .backing = gpa };
    {
        srv.gpa = ca_cold1_srv.allocator();
        st.gpa = ca_cold1_st.allocator();
        defer srv.gpa = gpa;
        defer st.gpa = gpa;
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        st.beginXfer(file);
        defer st.endXfer(file);
        try std.testing.expect(hydrateRange(&srv, fds[1], file, .{ .off = 0, .len = content.len }, content.len, &scratch));
        try std.testing.expect(verifyRange(&srv, fds[1], file, .{ .off = 0, .len = content.len }, content.len, &scratch));
    }
    try std.testing.expectEqual(@as(usize, 0), ca_cold1_srv.allocs);
    try std.testing.expect(ca_cold1_st.allocs >= 1);

    // Second cold 3-piece range on a different file reuses the pooled buffer
    // (0 piece-sized allocations; srv.gpa still 0).
    const origin2_z = try sys.joinZ(&pbuf, origin_d, "multi2.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin2_z, &content));
    const file2 = try st.get("multi2.bin", content.len, 1_000);
    defer st.releaseFile(file2);
    var ca_cold2_srv = CountingAlloc{ .backing = gpa };
    {
        srv.gpa = ca_cold2_srv.allocator();
        defer srv.gpa = gpa;
        const pool_ptr_before = st.hydrate_bufs[0].?.ptr;
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        st.beginXfer(file2);
        defer st.endXfer(file2);
        try std.testing.expect(hydrateRange(&srv, fds[1], file2, .{ .off = 0, .len = content.len }, content.len, &scratch));
        try std.testing.expect(verifyRange(&srv, fds[1], file2, .{ .off = 0, .len = content.len }, content.len, &scratch));
        try std.testing.expectEqual(pool_ptr_before, scratch.hbuf.?.bytes.ptr);
    }
    try std.testing.expectEqual(@as(usize, 0), ca_cold2_srv.allocs);

    // Warm 3-piece range: zero heap allocs on both `srv.gpa` and `st.gpa`, caches `cfd`.
    var ca_warm_srv = CountingAlloc{ .backing = gpa };
    var ca_warm_st = CountingAlloc{ .backing = gpa };
    {
        srv.gpa = ca_warm_srv.allocator();
        st.gpa = ca_warm_st.allocator();
        defer srv.gpa = gpa;
        defer st.gpa = gpa;
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        st.beginXfer(file);
        defer st.endXfer(file);
        try std.testing.expect(hydrateRange(&srv, fds[1], file, .{ .off = 0, .len = content.len }, content.len, &scratch));
        try std.testing.expect(verifyRange(&srv, fds[1], file, .{ .off = 0, .len = content.len }, content.len, &scratch));
        try std.testing.expect(scratch.cfd >= 0);
    }
    try std.testing.expectEqual(@as(usize, 0), ca_warm_srv.allocs);
    try std.testing.expectEqual(@as(usize, 0), ca_warm_st.allocs);

    // `markFresh` tracks 64-piece bitmask + contiguous run; distant gap falls back.
    var anchored = RangeScratch{ .store = &st };
    anchored.markFresh(100);
    try std.testing.expect(anchored.isFresh(100));
    try std.testing.expect(!anchored.isFresh(99));
    anchored.markFresh(163);
    try std.testing.expect(anchored.isFresh(163));
    anchored.markFresh(164);
    try std.testing.expect(anchored.isFresh(164));
    try std.testing.expect(!anchored.isFresh(165));
    try std.testing.expect(anchored.isFresh(100));
    // Non-contiguous piece past the extended run conservatively falls back to
    // verification rather than dropping the tracked run.
    anchored.markFresh(300);
    try std.testing.expect(!anchored.isFresh(300));
    try std.testing.expect(anchored.isFresh(164));
}

test "verifyRange stream-hashes pieces past 64 KiB and detects chunk-3 corruption" {
    const gpa = std.testing.allocator;
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const ps: u32 = 131_072 + 123; // 2 full 64 KiB chunks + 123-byte 3rd chunk
    const data = try gpa.alloc(u8, ps);
    defer gpa.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);

    var want: [piece.digest_len]u8 = undefined;
    piece.digest(data, &want);

    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-vrange64k");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-vrange64k");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, ps);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const file = try st.get("chunk3.bin", ps, 1_000);
    defer st.releaseFile(file);
    try std.testing.expectEqual(ps, (try st.beginFill(file, 0, 1_000)).len);
    try std.testing.expectEqual(@as(i32, 0), st.completeFill(file, 0, data, want, 1_000));

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = "s", .store = &st };
    var fds: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);

    // Intact 3-chunk warm piece passes verifyRange with cached cfd.
    {
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        st.beginXfer(file);
        defer st.endXfer(file);
        try std.testing.expect(verifyRange(&srv, fds[1], file, .{ .off = 0, .len = ps }, ps, &scratch));
        try std.testing.expect(scratch.cfd >= 0);
        try std.testing.expectEqual(@as(u64, 0), st.stats.serve_verify_fail.load(.monotonic));
    }

    // Corrupt a single byte in the 3rd chunk (offset >= 131_072) and verify
    // verifyRange rejects it, increments serve_verify_fail, and heals the mark.
    const corrupt_off: u64 = 131_072 + 50;
    const flipped = [1]u8{data[@intCast(corrupt_off)] ^ 0xff};
    const cfd = st.openCache(file);
    try std.testing.expect(cfd >= 0);
    try std.testing.expectEqual(@as(isize, 1), sys.pwriteAll(cfd, &flipped, corrupt_off));

    {
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        st.beginXfer(file);
        defer st.endXfer(file);
        try std.testing.expect(!verifyRange(&srv, fds[1], file, .{ .off = 0, .len = ps }, ps, &scratch));
        try std.testing.expectEqual(@as(u64, 1), st.stats.serve_verify_fail.load(.monotonic));
        try std.testing.expect(!st.bitSet(file, 0));
    }
}

test "handleConn records real http_nanos for served /have and /data replies" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-httpnanos");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-httpnanos");
    defer sys.deleteTree(std.testing.io, cache_d);

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try sys.joinZ(&pbuf, origin_d, "timed.bin");
    const content: [64]u8 = @splat('T');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, &content));

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 64);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const file = try st.get("timed.bin", content.len, 1_000);
    defer st.releaseFile(file);

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = "s", .store = &st };
    var rbuf: [4096]u8 = undefined;

    // Hold `file.mu` 25 ms after `serveHave` takes a ref (`refs > 2`) to verify `http_nanos`.
    {
        var ready = std.atomic.Value(bool).init(false);
        const holder = try std.Thread.spawn(.{}, struct {
            fn run(f: *store_mod.Store.Cached, r: *std.atomic.Value(bool)) void {
                f.mu.lockUncancelable(std.testing.io);
                r.store(true, .release);
                const deadline = sys.monoMs(std.testing.io) +| 2_000;
                while (f.refs.load(.monotonic) <= 2 and sys.monoMs(std.testing.io) < deadline)
                    sys.sleepMs(std.testing.io, 1);
                sys.sleepMs(std.testing.io, 25);
                f.mu.unlock(std.testing.io);
            }
        }.run, .{ file, &ready });
        {
            const deadline = sys.monoMs(std.testing.io) +| 5_000;
            while (!ready.load(.acquire) and sys.monoMs(std.testing.io) < deadline)
                sys.sleepMs(std.testing.io, 1);
            // Fail in seconds, not by hanging the suite, if the holder never runs.
            try std.testing.expect(ready.load(.acquire));
        }
        const have_reply = try stageRequest(&srv, "GET /have?path=timed.bin HTTP/1.1\r\nAuthorization: Bearer s\r\n\r\n", &rbuf);
        holder.join();
        try std.testing.expect(std.mem.startsWith(u8, have_reply, "HTTP/1.1 200"));
    }
    const after_have_cnt = st.stats.http_completed.load(.monotonic);
    const after_have_ns = st.stats.http_nanos.load(.monotonic);
    try std.testing.expectEqual(@as(u64, 1), after_have_cnt);
    try std.testing.expect(after_have_ns >= 10_000_000);

    // Hold exclusive content_mu + content_active until serveData enters (refs > 2),
    // then hold 25 ms more so beginXfer spends real time inside the timed region.
    {
        var ready = std.atomic.Value(bool).init(false);
        const holder = try std.Thread.spawn(.{}, struct {
            fn run(f: *store_mod.Store.Cached, r: *std.atomic.Value(bool)) void {
                f.content_mu.lockUncancelable(std.testing.io);
                f.content_active.store(true, .seq_cst);
                r.store(true, .release);
                const deadline = sys.monoMs(std.testing.io) +| 2_000;
                while (f.refs.load(.monotonic) <= 2 and sys.monoMs(std.testing.io) < deadline)
                    sys.sleepMs(std.testing.io, 1);
                sys.sleepMs(std.testing.io, 25);
                f.content_active.store(false, .release);
                f.content_mu.unlock(std.testing.io);
            }
        }.run, .{ file, &ready });
        {
            const deadline = sys.monoMs(std.testing.io) +| 5_000;
            while (!ready.load(.acquire) and sys.monoMs(std.testing.io) < deadline)
                sys.sleepMs(std.testing.io, 1);
            try std.testing.expect(ready.load(.acquire));
        }
        const data_reply = try stageRequest(&srv, "GET /data?path=timed.bin HTTP/1.1\r\nAuthorization: Bearer s\r\nRange: bytes=0-63\r\n\r\n", &rbuf);
        holder.join();
        try std.testing.expect(std.mem.startsWith(u8, data_reply, "HTTP/1.1 206"));
    }
    try std.testing.expectEqual(@as(u64, 2), st.stats.http_completed.load(.monotonic));
    try std.testing.expect(st.stats.http_nanos.load(.monotonic) - after_have_ns >= 10_000_000);
}

test "Server worker pool reuses warm threads across sequential requests" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pool-reuse");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pool-reuse");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    for (0..20) |_| {
        var res = try roundTrip(port, "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 200 OK\r\n"));
        // Wait until worker is idle before next request to avoid scheduling race.
        const deadline = sys.monoMs(std.testing.io) +| 2_000;
        while (sys.monoMs(std.testing.io) < deadline) {
            srv.server.pool_mu.lockUncancelable(std.testing.io);
            const idle = srv.server.pool_idle;
            srv.server.pool_mu.unlock(std.testing.io);
            if (idle >= 1) break;
            sys.sleepMs(std.testing.io, 1);
        }
    }
    srv.server.pool_mu.lockUncancelable(std.testing.io);
    const spawned = srv.server.pool_spawned;
    srv.server.pool_mu.unlock(std.testing.io);
    try std.testing.expectEqual(@as(u32, 1), spawned);
}

test "Server worker pool runs every concurrent job exactly once" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pool-once");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pool-once");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();

    // Deterministic pool scaling: no live accept loop. Each batch dispatches
    // socketpair jobs straight to dispatchConn while a gate file's mu is held,
    // so every correct-PSK /have handler blocks inside serveHave until the
    // gate releases. With all workers busy and queued work ahead, each
    // dispatchCond must spawn a new worker until max_inflight -- spawning no
    // longer depends on accept/thread scheduling winning a race.
    srv.server.running.store(false, .release);
    if (srv.accept_thread) |t| {
        t.join();
        srv.accept_thread = null;
    }
    // Gate file for /have handlers.
    var pbuf: [c.PATH_MAX]u8 = undefined;
    const gate_z = try sys.joinZ(&pbuf, origin_d, "gate.bin");
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(gate_z, "0123456789abcdef"));
    const gate_file = try srv.store.get("gate.bin", 16, 1_000);
    defer srv.store.releaseFile(gate_file);

    const req = "GET /have?path=gate.bin HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n";
    for ([_]usize{ 1, 7, Server.max_inflight }) |n_jobs| {
        // Hold gate.mu: serveHave acquires it, so dispatched handlers block.
        gate_file.mu.lockUncancelable(std.testing.io);
        const before_ok = srv.store.stats.http_ok.load(.monotonic);
        var pairs: [Server.max_inflight][2]c_int = undefined;
        for (pairs[0..n_jobs]) |*pair| {
            try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, pair));
            _ = sys.setSockTimeout(pair[1], 5000);
            try std.testing.expect(sys.writeAll(pair[0], req) == @as(isize, @intCast(req.len)));
            _ = c.shutdown(pair[0], c.SHUT_WR);
            _ = srv.server.http_inflight.fetchAdd(1, .monotonic);
            dispatchConn(&srv.server, pair[1], std.mem.zeroes(c.struct_sockaddr_in));
            pair[1] = -2; // ownership transferred to pool (closed by handleConn)
        }
        // By construction every dispatch past the first spawned a worker:
        // handlers are all blocked on gate.mu, so idle workers cannot cover
        // queued work. Wait until spawned reaches n_jobs (cap: max_inflight).
        {
            const deadline = sys.monoMs(std.testing.io) +| 10_000;
            var scaled = false;
            while (sys.monoMs(std.testing.io) < deadline) {
                srv.server.pool_mu.lockUncancelable(std.testing.io);
                const spawned = srv.server.pool_spawned;
                srv.server.pool_mu.unlock(std.testing.io);
                if (spawned >= @as(u32, @intCast(n_jobs))) {
                    scaled = true;
                    break;
                }
                sys.sleepMs(std.testing.io, 1);
            }
            gate_file.mu.unlock(std.testing.io);
            try std.testing.expect(scaled);
        }
        // Release gate, drain fully, then assert exactly-once via http_ok.
        const deadline = sys.monoMs(std.testing.io) +| 10_000;
        var done = false;
        while (sys.monoMs(std.testing.io) < deadline) {
            srv.server.pool_mu.lockUncancelable(std.testing.io);
            const len = srv.server.pool_len;
            srv.server.pool_mu.unlock(std.testing.io);
            const inflight = srv.server.http_inflight.load(.monotonic);
            const cnt = srv.store.stats.http_ok.load(.monotonic);
            if (len == 0 and inflight == 0 and cnt - before_ok == n_jobs) {
                done = true;
                break;
            }
            if (cnt - before_ok > n_jobs) break;
            sys.sleepMs(std.testing.io, 1);
        }
        for (pairs[0..n_jobs]) |pair| {
            var drain: [64]u8 = undefined;
            while (sys.readOnce(pair[0], &drain) catch @as(isize, 0) > 0) {}
            sys.close(pair[0]);
        }
        try std.testing.expect(done);
        // Pool must actually have scaled beyond 1 worker.
        srv.server.pool_mu.lockUncancelable(std.testing.io);
        const spawned = srv.server.pool_spawned;
        srv.server.pool_mu.unlock(std.testing.io);
        if (n_jobs > 1) try std.testing.expect(spawned > 1);
    }
}

test "Server worker pool spawns a second worker when the first is blocked" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-pool-scale");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-pool-scale");
    defer sys.deleteTree(std.testing.io, cache_d);

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    var addr = loopbackAddr(srv.port());

    // First connection: partial head with no terminator keeps its worker in
    // `readHeadFull` (10s deadline) until we complete it below.
    const held = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(held >= 0);
    defer sys.close(held);
    try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, held, &addr, 5000));
    const partial = "GET /ping HTTP/1.1\r\nHost: x\r\n";
    try std.testing.expect(sys.writeAll(held, partial) == @as(isize, @intCast(partial.len)));

    // Wait until the pool has exactly one busy worker (spawned, not idle).
    {
        const deadline = sys.monoMs(std.testing.io) +| 5_000;
        var ready = false;
        while (sys.monoMs(std.testing.io) < deadline) {
            srv.server.pool_mu.lockUncancelable(std.testing.io);
            const one_busy = srv.server.pool_spawned == 1 and srv.server.pool_idle == 0;
            srv.server.pool_mu.unlock(std.testing.io);
            if (one_busy) {
                ready = true;
                break;
            }
            sys.sleepMs(std.testing.io, 1);
        }
        try std.testing.expect(ready);
    }

    // Second connection must spawn a second worker; its reply proves it ran
    // while the first worker stayed blocked on the partial head.
    var res = try roundTrip(srv.port(), "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer res.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 200 OK\r\n"));
    srv.server.pool_mu.lockUncancelable(std.testing.io);
    const spawned = srv.server.pool_spawned;
    srv.server.pool_mu.unlock(std.testing.io);
    try std.testing.expect(spawned > 1);

    // Release the held worker by completing its head; drain before stop.
    const rest = "Authorization: Bearer secret\r\nConnection: close\r\n\r\n";
    _ = sys.writeAll(held, rest);
    sys.setSockTimeout(held, 5000);
    var drain: [256]u8 = undefined;
    while (true) {
        const n = sys.readOnce(held, &drain) catch break;
        if (n == 0) break;
    }
}

test "fillFromPeers releases probe_inflight before data transfer starts" {
    const gpa = std.testing.allocator;
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-proberelease");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-proberelease");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();

    // Local stub peer: answers /have immediately with bit 0 set, then pauses
    // on /data so we can observe probe_inflight while fetchFromCands is active.
    const lfd = sys.socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(lfd >= 0);
    defer sys.close(lfd);
    sys.setReuseAddr(lfd);
    var laddr = loopbackAddr(0);
    try std.testing.expectEqual(@as(i32, 0), sys.bind(lfd, &laddr));
    try std.testing.expectEqual(@as(i32, 0), sys.listen(lfd, 8));
    const port = boundPort(lfd);

    var in_data = std.atomic.Value(bool).init(false);
    var release_data = std.atomic.Value(bool).init(false);
    const peer_thread = try std.Thread.spawn(.{}, struct {
        fn run(listen_fd: c_int, entered_data: *std.atomic.Value(bool), go: *std.atomic.Value(bool)) void {
            var p: c.struct_sockaddr_in = undefined;
            // Connection 1: /have
            const fd1 = sys.accept(listen_fd, &p);
            if (fd1 >= 0) {
                defer sys.close(fd1);
                var buf: [1024]u8 = undefined;
                _ = sys.readOnce(fd1, &buf) catch {};
                const rep = "HTTP/1.1 200 OK\r\nX-Piece-Size: 16\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\x01";
                _ = sys.writeAll(fd1, rep);
            }
            // Connection 2: /data (hold open until main thread checks probeTryClaim)
            const fd2 = sys.accept(listen_fd, &p);
            if (fd2 >= 0) {
                defer sys.close(fd2);
                var buf: [1024]u8 = undefined;
                _ = sys.readOnce(fd2, &buf) catch {};
                entered_data.store(true, .release);
                const peer_deadline = sys.monoMs(std.testing.io) +| 10_000;
                while (!go.load(.acquire) and sys.monoMs(std.testing.io) < peer_deadline)
                    sys.sleepMs(std.testing.io, 1);
                const rep = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-15/16\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef";
                _ = sys.writeAll(fd2, rep);
            }
        }
    }.run, .{ lfd, &in_data, &release_data });

    var cat = discover.Catalog.init(gpa, std.testing.io, origin_d, "me", &.{}, &.{}, &.{});
    defer cat.deinit();
    try cat.paths.append(gpa, .{ .peer_id = "p1", .ip = "127.0.0.1", .port = port, .ewma_bps = 1e9, .hops = 0 });

    var out: [16]u8 = undefined;
    var fill_ok = std.atomic.Value(bool).init(false);
    const filler = try std.Thread.spawn(.{}, struct {
        fn run(a: std.mem.Allocator, c_ptr: *discover.Catalog, buf: []u8, stats: *store_mod.Stats, ok: *std.atomic.Value(bool)) void {
            fillFromPeers(a, "secret", c_ptr, "rel.bin", 0, 16, buf, stats) catch return;
            ok.store(true, .release);
        }
    }.run, .{ gpa, &cat, &out, &st.stats, &fill_ok });

    {
        const deadline = sys.monoMs(std.testing.io) +| 5_000;
        while (!in_data.load(.acquire) and sys.monoMs(std.testing.io) < deadline)
            sys.sleepMs(std.testing.io, 1);
        release_data.store(true, .release);
        try std.testing.expect(in_data.load(.acquire));
    }
    // While filler is blocked inside /data transfer, probe_inflight must
    // already have been released so concurrent readers are not stranded.
    const claim = cat.probeTryClaim("rel.bin");
    if (claim == .claimed) cat.probeRelease("rel.bin");
    filler.join();
    peer_thread.join();

    try std.testing.expectEqual(discover.Catalog.ProbeClaim.claimed, claim);
    try std.testing.expect(fill_ok.load(.acquire));
    try std.testing.expectEqualStrings("0123456789abcdef", &out);
}

test "hydrateRange replies 500 when a concurrent shrink races the range" {
    const gpa = std.testing.allocator;
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hrshrink");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hrshrink");
    defer sys.deleteTree(std.testing.io, cache_d);

    var pbuf: [c.PATH_MAX]u8 = undefined;
    const origin_z = try sys.joinZ(&pbuf, origin_d, "shrink.bin");
    const content: [32]u8 = @splat('S');
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(origin_z, &content));

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = "s", .store = &st };
    const file = try st.get("shrink.bin", 32, 1_000);
    defer st.releaseFile(file);

    // Subcase A: shrink to 16 puts piece 1 past EOF -> beginFill returns .raced
    // and hydrateRange must reply 500 instead of continuing.
    {
        var fds: [2]c_int = undefined;
        try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
        defer sys.close(fds[0]);
        defer sys.close(fds[1]);
        st.beginXfer(file);
        defer st.endXfer(file);
        const f_s1 = try st.get("shrink.bin", 16, 1_000);
        st.releaseFile(f_s1);
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        try std.testing.expect(!hydrateRange(&srv, fds[1], file, .{ .off = 16, .len = 16 }, 32, &scratch));
        var rbuf: [256]u8 = undefined;
        const n = c.recv(fds[0], &rbuf, rbuf.len, c.MSG_DONTWAIT);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.startsWith(u8, rbuf[0..@intCast(n)], "HTTP/1.1 500"));
    }

    // Subcase B: mid-piece shrink to 20 -> beginFill returns .len = 4 != 16;
    // hydrateRange must abortFill and reply 500 instead of marking fresh.
    {
        var fds: [2]c_int = undefined;
        try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
        defer sys.close(fds[0]);
        defer sys.close(fds[1]);
        st.beginXfer(file);
        defer st.endXfer(file);
        const f_s2 = try st.get("shrink.bin", 20, 1_000);
        st.releaseFile(f_s2);
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        try std.testing.expect(!hydrateRange(&srv, fds[1], file, .{ .off = 16, .len = 16 }, 32, &scratch));
        var rbuf: [256]u8 = undefined;
        const n = c.recv(fds[0], &rbuf, rbuf.len, c.MSG_DONTWAIT);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.startsWith(u8, rbuf[0..@intCast(n)], "HTTP/1.1 500"));
        try std.testing.expect(!st.bitSet(file, 1));
    }

    // Subcase C: shrink to 20 + valid 4-byte refill -> both `hydrateRange` and
    // `verifyRange` reply 500 for stale `file_size=32` without false verify fail/heal.
    {
        const tail4: [4]u8 = @splat('V');
        var h4: [piece.digest_len]u8 = undefined;
        piece.digest(&tail4, &h4);
        st.beginXfer(file);
        defer st.endXfer(file);
        try std.testing.expectEqual(@as(u32, 4), (try st.beginFill(file, 1, 1_000)).len);
        var marked = false;
        try std.testing.expectEqual(@as(i32, 0), st.completeFillMarked(file, 1, &tail4, h4, 1_000, &marked));
        try std.testing.expect(marked);

        var fds: [2]c_int = undefined;
        try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
        defer sys.close(fds[0]);
        defer sys.close(fds[1]);
        var scratch = RangeScratch{ .store = &st };
        defer scratch.deinit();
        try std.testing.expect(!hydrateRange(&srv, fds[1], file, .{ .off = 16, .len = 16 }, 32, &scratch));
        var rbuf: [256]u8 = undefined;
        const n = c.recv(fds[0], &rbuf, rbuf.len, c.MSG_DONTWAIT);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.startsWith(u8, rbuf[0..@intCast(n)], "HTTP/1.1 500"));

        var fds2: [2]c_int = undefined;
        try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds2));
        defer sys.close(fds2[0]);
        defer sys.close(fds2[1]);
        try std.testing.expect(!verifyRange(&srv, fds2[1], file, .{ .off = 16, .len = 16 }, 32, &scratch));
        const n2 = c.recv(fds2[0], &rbuf, rbuf.len, c.MSG_DONTWAIT);
        try std.testing.expect(n2 > 0);
        try std.testing.expect(std.mem.startsWith(u8, rbuf[0..@intCast(n2)], "HTTP/1.1 500"));
        try std.testing.expectEqual(@as(u64, 0), st.stats.serve_verify_fail.load(.monotonic));
        try std.testing.expect(st.bitSet(file, 1));
    }
}

test "RangeScratch marks contiguous runs past 64 pieces and after a warm gap" {
    var st: store_mod.Store = undefined;
    // Pure contiguous 256-piece cold run (0..255).
    {
        var s = RangeScratch{ .store = &st };
        var i: u32 = 0;
        while (i < 256) : (i += 1) s.markFresh(i);
        i = 0;
        while (i < 256) : (i += 1) try std.testing.expect(s.isFresh(i));
        try std.testing.expect(!s.isFresh(256));
    }
    // Cold piece 0, warm gap at piece 1, then 100 cold pieces (2..101).
    {
        var s = RangeScratch{ .store = &st };
        s.markFresh(0);
        var i: u32 = 2;
        while (i < 102) : (i += 1) s.markFresh(i);
        try std.testing.expect(s.isFresh(0));
        try std.testing.expect(!s.isFresh(1));
        i = 2;
        while (i < 102) : (i += 1) try std.testing.expect(s.isFresh(i));
        try std.testing.expect(!s.isFresh(102));
    }
    // Boundary: pi == maxInt(u32) must not overflow fresh_run_end.
    {
        var s = RangeScratch{ .store = &st };
        const max_u32 = std.math.maxInt(u32);
        s.markFresh(max_u32);
        try std.testing.expect(s.isFresh(max_u32));
        try std.testing.expect(!s.isFresh(max_u32 - 1));
    }
}

test "hydrateRange aborts before claiming HydrateBuf when invalPending is active" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-hr-inval");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-hr-inval");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 16);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .store = &st, .psk = "psk" };
    const f = try st.get("inval.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    st.beginXfer(f);
    defer st.endXfer(f);
    f.markInvalidatedUnderXfer();

    var fds: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);

    var scratch = RangeScratch{ .store = &st };
    defer scratch.deinit();
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    try std.testing.expect(!hydrateRange(&srv, fds[1], f, .{ .off = 0, .len = 16 }, 16, &scratch));
    try std.testing.expect(scratch.hbuf == null);
}

test "streamRange reads origin directly for ranges straddling piece.trackedEnd" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-o-sr-track");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-c-sr-track");
    defer sys.deleteTree(std.testing.io, cache_d);

    var st = store_mod.Store.init(gpa, std.testing.io, origin_d, cache_d, 1);
    defer st.deinit();
    try std.testing.expectEqual(@as(i32, 0), st.ensureLayout());

    const tail_off: u64 = @as(u64, std.math.maxInt(u32));
    const straddle_off: u64 = tail_off - 4;
    const pattern = "STRADDLE";
    var pb: [256]u8 = undefined;
    var zb: [256]u8 = undefined;
    const ofp = try std.mem.print(&pb, "{s}/huge.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&zb, ofp), ""));
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), st.originPwrite("huge.bin", pattern, straddle_off));

    const f = try st.get("huge.bin", 16, sys.monoSec(std.testing.io));
    defer st.releaseFile(f);
    const huge_size = straddle_off + pattern.len;
    const span: piece.Span = .{ .off = straddle_off, .len = pattern.len };
    try std.testing.expect(!piece.rangeTracked(span, huge_size, st.piece_size));

    var srv = Server{ .gpa = gpa, .io = std.testing.io, .store = &st, .psk = "psk" };
    var fds: [2]c_int = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds));
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);

    streamRange(&srv, fds[1], f, span, huge_size, -1, bodyDeadlineFor(std.testing.io, pattern.len));
    var got: [pattern.len]u8 = undefined;
    const n = c.recv(fds[0], &got, got.len, c.MSG_DONTWAIT);
    try std.testing.expectEqual(@as(isize, @intCast(pattern.len)), n);
    try std.testing.expectEqualStrings(pattern, &got);
}

/// Stages one request against `srv` over a socketpair and returns full reply slice.
fn stageRequest(srv: *Server, head: []const u8, rbuf: []u8) ![]u8 {
    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return error.Socket;
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);
    if (sys.writeAll(fds[0], head) < 0) return error.Write;
    _ = c.shutdown(fds[0], c.SHUT_WR);
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    _ = srv.http_inflight.fetchAdd(1, .monotonic);
    handleConn(srv, fds[1], std.mem.zeroes(c.struct_sockaddr_in));
    fds[1] = -1;
    var got_len: usize = 0;
    while (got_len < rbuf.len) {
        const r = c.recv(fds[0], &rbuf[got_len], rbuf.len - got_len, c.MSG_DONTWAIT);
        if (r <= 0) break;
        got_len += @intCast(r);
    }
    return rbuf[0..got_len];
}
