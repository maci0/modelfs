//! Peer HTTP server (/ping, /have, /data) and the matching fetch
//! client: bearer auth, bounded head reads, range hydration, and zero-copy
//! streaming.
const std = @import("std");
const piece = @import("piece.zig");
const proto = @import("proto.zig");
const sys = @import("sys.zig");
const store_mod = @import("store.zig");
const discover = @import("discover.zig");
const fuzzcorpus = @import("fuzzcorpus.zig");
const c = sys.c;

pub const Server = struct {
    /// Concurrent connection handlers the accept loop admits, and the worker
    /// count fillFromPeers probes with: probing harder than a peer accepts
    /// would only buy rejections, so both sides share one cap.
    const max_inflight: u32 = 16;

    gpa: std.mem.Allocator,
    io: std.Io,
    psk: []const u8,
    store: *store_mod.Store,
    listen_fds: std.ArrayList(c_int) = .empty,
    /// Guards listen_fds between serve()'s accept-loop spawner and stop():
    /// an unmount landing while the freshly spawned serve thread is still
    /// walking the list would otherwise close fds and free the list under it.
    /// bindAll runs strictly before either thread exists, so it needs no lock.
    fds_mu: std.Io.Mutex = .init,
    running: std.atomic.Value(bool) = .init(true),
    http_inflight: std.atomic.Value(u32) = .init(0),
    /// Accept loops still running: incremented on entry, decremented on exit,
    /// so a test can assert serve() joined every loop it started instead of
    /// stranding one past shutdown.
    accept_loops: std.atomic.Value(u32) = .init(0),
    /// Monotonic ms of the last journal line for a rejected bearer. The
    /// inflight cap bounds *concurrent* 401 handlers, but a scanner that
    /// serially opens and drops connections can still drive one warn per
    /// request; the CAS in handleConn caps the journal rate at one line per
    /// auth_warn_min_gap_ms while http_unauthorized keeps the exact count.
    /// Initialized to -auth_warn_min_gap_ms so a fresh server logs its first
    /// warning even when monotonic uptime is below one second.
    last_auth_warn_ms: std.atomic.Value(i64) = .init(-auth_warn_min_gap_ms),
    last_method_warn_ms: std.atomic.Value(i64) = .init(-auth_warn_min_gap_ms),
    /// Monotonic ms of the last journal line for a connection refused at the
    /// inflight cap. The cap is a self-inflicted refusal: fetchers on the
    /// other end see a timeout, so the source address is the only way to
    /// tell one peer flooding this node from a fleet-wide overload. The same
    /// CAS gap caps the journal while http_dropped keeps the exact count.
    last_drop_warn_ms: std.atomic.Value(i64) = .init(-auth_warn_min_gap_ms),
    /// Lazy-cached SHA-256 digest of `psk` (0 = uninitialized, 1 = computing,
    /// 2 = ready) so `handleConn` does not re-hash the static cluster PSK on
    /// every peer request.
    psk_hash_state: std.atomic.Value(u8) = .init(0),
    psk_hash: [32]u8 = undefined,

    /// Bounded lazy worker pool (capped at `max_inflight` = 16 threads) fed by
    /// a fixed ring buffer so steady-state `/ping`, `/have`, and `/data`
    /// connections reuse warm worker stacks without per-request thread spawns,
    /// stack page faults, or `munmap` TLB shootdowns.
    pool_mu: std.Io.Mutex = .init,
    pool_cond: std.Io.Condition = .init,
    pool_queue: [max_inflight]ConnJob = undefined,
    pool_head: u32 = 0,
    pool_len: u32 = 0,
    pool_idle: u32 = 0,
    pool_spawned: u32 = 0,
    pool_closed: bool = false,
    /// Detached pool worker threads still alive (incremented before spawn,
    /// decremented as each worker's final action after releasing `pool_mu`).
    pool_alive: std.atomic.Value(u32) = .init(0),

    const ConnJob = struct {
        fd: c_int,
        peer: c.struct_sockaddr_in,
    };

    /// True while any HTTP connection is inflight or any worker thread has not
    /// finished exiting. Shutdown drain loops (`State.deinit`, `TestServer.stop`)
    /// wait for `!isBusy()` before destroying `Server`/`Store`.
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
        // SO_REUSEADDR alone keeps restarts fast (TIME_WAIT leftovers from
        // accepted connections do not block the rebind). SO_REUSEPORT would
        // let a second modelfs bind the same live port and silently split
        // connections between the old and new process -- usually different
        // PSKs, so peers see random 401s -- instead of failing the duplicate
        // start loudly like the FUSE mount side does.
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

    /// Take over an already-listening fd (handover). Does not bind or
    /// listen. SO_REUSEPORT is refused so a replacement cannot split the
    /// port with another daemon. CLOEXEC is set: the auto_unmount helper
    /// must not inherit this fd after attach.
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

    /// Empty the listen list without closing or shutting down, so exec can
    /// inherit the fds. stop() would close them.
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
        // The spawn phase takes fds_mu so stop() cannot tear the list down
        // mid-walk; it must NOT span the join below, or an unmount would
        // block in stop() behind a lock serve only releases after every
        // accept loop exits.
        {
            // Reserve one slot per listener before spawning anything: an
            // append failure after a spawn used to detach that accept loop
            // beyond the join-all below, leaving it unsupervised at shutdown.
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
        // The accepted address rides along so security-relevant events can
        // name their source; connection handlers are the only consumers.
        var peer: c.struct_sockaddr_in = undefined;
        const cfd = sys.accept(fd, &peer);
        if (cfd < 0) {
            if (!self.running.load(.acquire)) return;
            const e = sys.errno();
            // A listener fd that can no longer accept (EBADF/EINVAL/ENOTSOCK,
            // e.g. closed out from under the loop) would otherwise spin here
            // at 50 Hz forever with the port silently unserved.
            if (e == c.EBADF or e == c.EINVAL or e == c.ENOTSOCK) {
                std.log.warn("peer http: listen fd {d} unusable (errno {d}); port unserved", .{ fd, e });
                return;
            }
            // One line per consecutive-failure run, not one per retry: fd
            // exhaustion (EMFILE/ENFILE) is worth acting on, a 50 Hz stream is
            // noise that hides everything else.
            if (!failing) std.log.warn("peer http: accept failed (errno {d}); retrying", .{e});
            failing = true;
            sys.sleepMs(self.io, 20);
            continue;
        }
        if (failing) std.log.info("peer http: accept recovered", .{});
        failing = false;
        // Claim-then-check with one atomic: several listen fds run accept
        // loops concurrently, and a load-then-add between two of them lets
        // every loop pass the cap at once. fetchAdd returns the previous
        // value, so exactly the claims beyond the cap undo themselves.
        if (self.http_inflight.fetchAdd(1, .monotonic) >= Server.max_inflight) {
            _ = self.http_inflight.fetchSub(1, .monotonic);
            // Counted on every refusal; the line is rate-limited, not
            // dropped. Logging nothing at all left the operator with
            // `httpdrop=N` and no way to tell one peer opening connections
            // faster than this node can drain them from a fleet-wide
            // overload. The CAS in claimDropWarn keeps the same bound the
            // 401 and 405 lines use, so a connection storm cannot buy a warn
            // per accept; status.json keeps the exact count either way.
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

/// Enqueues an admitted connection for the bounded worker pool, spawning a new
/// worker lazily up to `Server.max_inflight` when idle workers cannot cover
/// queued demand.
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
            // If zero workers remain to drain the queue, close every queued
            // connection immediately so http_inflight is never stranded.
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

/// Steady-state socket send/receive timeout for peer connections. Head
/// reads clamp it to the head budget's remainder and must restore it
/// afterwards, or a dribbled head leaves body streaming a millisecond-scale
/// send ceiling and piece transfers die mid-flight.
const sock_timeout_ms: u32 = 30_000;

/// Minimum gap between journal lines for rejected bearer requests (ms).
/// Every rejection still bumps http_unauthorized; the line is the audit
/// trail, not the counter, so one per second keeps the journal bounded
/// without hiding a probing campaign.
const auth_warn_min_gap_ms: i64 = 1000;

/// True when a 401 journal line may be emitted for `now_ms`: at most one
/// per auth_warn_min_gap_ms, claimed with a CAS so concurrent handlers
/// cannot pile up lines in the same window. The rejection itself is always
/// counted; only the line is throttled.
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
    // The cap refusal and the 401/405 lines share auth_warn_min_gap_ms but
    // not the slot: a saturated listener must still name its source.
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
    // Neighbours that must not be rejected by the same arm: a one-byte
    // range at the top of u64 (end-start+1 does not overflow) and the
    // largest span whose length still fits a u64 Content-Length.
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

/// SO_RCVBUF/SO_SNDBUF for every peer socket. The server accept path and the
/// outbound dial must agree: a lopsided pair turns throughput into the small
/// side's default window.
const sock_buf_bytes: c_int = 2 * 1024 * 1024;

/// Elapsed-time budget for one outbound dial (connect(2) wait plus the
/// steady socket timeout armed before it), measured with monoMs. A blocking
/// connect can otherwise sit for minutes on a blackholed peer address.
const dial_timeout_ms: u32 = 15_000;

/// Elapsed-time budget for reading one request/response head, measured with
/// monoMs. SO_RCVTIMEO is per-recv and resets on every dribbled byte, so
/// without a total cap one connection can hold an inflight slot (or a client
/// fill thread) forever by sending a partial head slower than the timeout.
const head_deadline_ms: i64 = 10_000;

/// Longest origin-relative path the wire can carry, in bytes: a decoded rel
/// must fit a PATH_MAX join against the origin/cache roots, so both the
/// client's encode buffer and the server's decode buffer take this size.
/// Stated in bytes (not characters): percent-decoding expands escapes to
/// the raw filename bytes a multi-byte name holds, and the filesystem
/// limit it must satisfy is a byte limit.
pub const max_rel_bytes: usize = sys.c.PATH_MAX;

/// Largest request head the protocol can produce: a PATH_MAX rel whose bytes
/// all need percent-escaping encodes to three times its length, and the
/// bearer token rides verbatim up to proto.max_psk_bytes, with method,
/// target framing, Host, Range, and Connection overhead under the slack.
/// sendRequest builds into this budget and the server reads heads into it,
/// so every request a client can legally emit fits one head read on both
/// sides; sizing either side smaller would drop those requests instead of
/// serving them.
const max_head_bytes: usize = max_rel_bytes * 3 + proto.max_psk_bytes + 512;

/// Elapsed-time budget for one response body, read or served, measured with
/// monoMs: a base allowance plus 1s per expected MiB (Content-Length is known
/// before any body byte moves). Same per-transfer-reset hole as the head budget covers: SO_RCVTIMEO
/// resets on every dribbled byte, so a slow sender must not hold a client fill
/// (and the piece's filling claim every other reader of that piece waits
/// behind) open-endedly; SO_SNDTIMEO resets on every drain, so a receiver
/// reading one byte per timeout window cannot pin a /data handler slot (plus
/// thread, socket, and entry reference) forever -- sixteen of those deaden the
/// peer service permanently. Scaled so healthy but slow links never trip it:
/// an 8 MiB piece gets 68s (needs ~0.1 MB/s).
const body_deadline_base_ms: i64 = 60_000;
const body_deadline_per_mib_ms: i64 = 1_000;

/// Deadline instant for the body budget above, stamped at the call so every
/// chunk check compares against one sample.
fn bodyDeadlineFor(io: std.Io, want_len: u64) i64 {
    // saturating, not @intCast: want_len is a peer-declared Content-Length on
    // the read side and an origin-reported file size on the /data serve side
    // (serveData's `want` is bounded by the origin stat, which a sparse file
    // on the origin sets freely), so it is not bounded by any cap this
    // function can rely on. A file past 8 EiB would overflow the cast, which
    // panics under the safety build and wraps silently in ReleaseFast.
    const mibs: i64 = @intCast(@min(@divFloor(want_len, 1024 * 1024), @as(u64, std.math.maxInt(i64))));
    return sys.monoMs(io) +| body_deadline_base_ms +| (mibs *| body_deadline_per_mib_ms);
}

/// Arms one blocking chunk against a total elapsed-time budget. False when
/// `deadline_ms` has already passed (the caller reports its own timeout
/// error); otherwise the socket timeout is clamped to the remaining budget,
/// so the last blocking syscall wakes at the deadline instead of a full
/// steady-state window. One copy of this rule for every head/body/send
/// loop: the clamp condition and the expiry comparison must not drift
/// between them. Connections close when a transfer stage ends, so the
/// clamp never needs restoring mid-stage (readHeadFull restores it for the
/// body stages that follow a completed head). Saturating remainder so a
/// deadline behind monoMs cannot wrap to a huge positive wait.
fn armRcvTimeout(io: std.Io, fd: c_int, deadline_ms: i64) bool {
    const remain_ms = deadline_ms -| sys.monoMs(io);
    if (remain_ms <= 0) return false;
    if (remain_ms < sock_timeout_ms)
        sys.setSockRcvTimeout(fd, @intCast(remain_ms));
    return true;
}

fn armSndTimeout(io: std.Io, fd: c_int, deadline_ms: i64) bool {
    const remain_ms = deadline_ms -| sys.monoMs(io);
    if (remain_ms <= 0) return false;
    if (remain_ms < sock_timeout_ms)
        sys.setSockSndTimeout(fd, @intCast(remain_ms));
    return true;
}

/// Cap on a peer-chosen Content-Length driving an allocation in
/// readFlexBodyAlloc. Caller-supplied destinations bypass it: their length is
/// verified against Content-Length instead.
const max_alloc_body_bytes: usize = 512 * 1024 * 1024;

/// Tighter cap on a peer-chosen /have body, which is a piece bitmap:
/// bytesLen(pieces) for the serving grid. 16 MiB names 2^27 pieces -- a 1 PiB
/// file at the default 8 MiB grid -- so any larger answer is broken or
/// hostile. Honoring it up to max_alloc_body_bytes would drive a half-gigabyte
/// allocation per probe, and havePut caches the answer (have_cache_cap
/// entries), pinning copies of it past the probe.
const max_have_body_bytes: usize = 16 * 1024 * 1024;

fn readHeadFull(io: std.Io, fd: c_int, buf: []u8, out_head_len: *usize, out_total_read: *usize) !void {
    return readHeadFullDeadline(io, fd, buf, out_head_len, out_total_read, sys.monoMs(io) +| head_deadline_ms);
}

fn readHeadFullDeadline(io: std.Io, fd: c_int, buf: []u8, out_head_len: *usize, out_total_read: *usize, deadline_ms: i64) !void {
    var n: usize = 0;
    while (n < buf.len) {
        if (!armRcvTimeout(io, fd, deadline_ms)) return error.HeadTimeout;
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

/// "IP:port" text for a connected peer's address, for security-event log
/// lines. Falls back to "unknown" rather than failing the caller: an
/// unformattable address (never seen with AF_INET accepts) must still log.
fn peerAddrText(peer: c.struct_sockaddr_in, buf: []u8) []const u8 {
    var ip_buf: [c.INET_ADDRSTRLEN]u8 = undefined;
    const ip = sys.dottedQuad(&ip_buf, peer.sin_addr.s_addr) orelse return "unknown";
    return std.mem.print(buf, "{s}:{d}", .{
        ip,
        std.mem.bigToNative(u16, peer.sin_port),
    }) catch "unknown";
}

/// A request that declares a body gets a bounded drain before the reply:
/// closing a socket with unread receive data sends RST instead of FIN, and
/// an RST discards the client's unread response queue -- the 401/405/404
/// replies exist to educate exactly the clients that send bodies, so they
/// must survive the close. Best-effort and bounded, so the drain cannot
/// become a new way to pin an inflight slot; every in-protocol request is a
/// bodyless GET, so only broken or probing clients pay this path.
const drain_body_cap_bytes: usize = 64 * 1024;
const drain_deadline_ms: i64 = 10_000;

/// User-space send chunk for a response body: the /have bitmap and the
/// /data sendfile fallback both drain a want-sized buffer this far at a
/// time, so a large range cannot drive a want-sized allocation.
const send_chunk_bytes: usize = 4 * 1024 * 1024;

fn drainDeclaredBody(io: std.Io, fd: c_int, cl: ?[]const u8, head_len: usize, total_read: usize) void {
    const cl_s = cl orelse return;
    const want = proto.parseU64Fast(cl_s) orelse return;
    var left: u64 = @min(want, drain_body_cap_bytes);
    // readHeadFull may have pulled body bytes past the head into head_buf
    // in the same readOnce; those are already off the socket and must not
    // be waited for again (a pipelined small body would otherwise stall
    // the full drain budget before the reply goes out).
    left -|= total_read -| head_len;
    if (left == 0) return;
    const deadline_ms = sys.monoMs(io) +| drain_deadline_ms;
    var buf: [4096]u8 = undefined;
    while (left > 0) {
        if (!armRcvTimeout(io, fd, deadline_ms)) return;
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
    // Arm SO_SNDTIMEO once for response writes; readHeadFull arms SO_RCVTIMEO
    // for the request head (2 timeout setsockopt syscalls total instead of 4).
    sys.setSockSndTimeout(fd, sock_timeout_ms);
    // Sized to max_head_bytes: the wire form of a legal deeply-nested
    // non-ASCII path plus a full-size bearer token must complete here, or
    // the connection is dropped as malformed instead of served.
    // readHeadFull arms head_deadline_ms via armRcvTimeout before its first
    // read and restores sock_timeout_ms on completion.
    var head_buf: [max_head_bytes]u8 = undefined;
    var n: usize = 0;
    var total_read: usize = 0;
    readHeadFull(self.io, fd, &head_buf, &n, &total_read) catch {
        // Connect-and-drop scanners, dribbled heads, oversized heads: the
        // request never became routable, so there is nothing to answer and
        // logging each one would only hand scanners a log-flooding lever.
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
    // A completed head whose request line names no target ("HELP\r\n") is the
    // same scanner noise the timeout/oversize paths count; a bare drop here
    // would make those probes invisible to status.json.
    const target = it.next() orelse {
        countMalformed(self);
        return;
    };
    // Before any reply path, so the status line survives the close even for
    // a client that sent a body with its (broken) request.
    // Auth, Range, and Content-Length in a single pass over the request head
    // instead of three separate header scans: drainDeclaredBody and the later
    // CL digit check reuse the same slice.
    const auth_h, const range_h, const cl_h = proto.headerGet3(head, "Authorization", "Range", "Content-Length");
    drainDeclaredBody(self.io, fd, cl_h, n, total_read);
    const auth = auth_h orelse "";
    if (!proto.bearerOkDigest(auth, self.pskDigest())) {
        // Security-relevant event: without this line a wrong-PSK node or an
        // unauthenticated prober is invisible to the operator, and without
        // the source address a probing campaign leaves nothing to
        // investigate after the fact. The counter below stays exact on every
        // rejection for status.json; the journal line is capped to one per
        // auth_warn_min_gap_ms because the inflight cap only bounds
        // *concurrent* 401s -- a scanner that serially opens and drops
        // connections can otherwise fill the operator's log volume one warn
        // per request. Auth runs before the method gate so an
        // unauthenticated POST cannot learn that GET is the only verb this
        // listener accepts.
        _ = self.store.stats.http_unauthorized.fetchAdd(1, .monotonic);
        if (claimAuthWarn(self, sys.monoMs(self.io))) {
            var abuf: [64]u8 = undefined;
            std.log.warn("peer http: rejected unauthorized request from {s}", .{peerAddrText(peer, &abuf)});
        }
        // RFC 9110 §15.5.2: a 401 must carry a challenge naming the scheme
        // a client should retry with; same empty-body framing as replyStatus.
        reply(fd, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    if (!std.mem.eql(u8, method, "GET")) {
        _ = self.store.stats.http_405.fetchAdd(1, .monotonic);
        if (claimMethodWarn(self, sys.monoMs(self.io))) {
            var abuf: [64]u8 = undefined;
            // The request-line method is attacker-chosen once the bearer
            // check has passed. Echoing it verbatim would let a PSK holder
            // forge follow-up journal lines (CR/LF) or inject terminal
            // escapes, the same class a planted lease name already cannot.
            std.log.warn("peer http: rejected unsupported {s} from {s}", .{ proto.displayName(method), peerAddrText(peer, &abuf) });
        }
        // RFC 9110 §15.5.5: a 405 must name the methods the resource
        // supports, so a probing client can discover the shape of the API.
        reply(fd, "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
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
        // Liveness probe: what health checks, load balancers, and monitoring
        // poll to know the process is alive and answering on its listen port.
        // Untimed on purpose: http_ok counts data-plane replies, and folding
        // ping wall time into http_nanos would make a health-check poll fire
        // an otherwise-idle tick line of zeros (http_us 0, httpok 0).
        reply(fd, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return;
    }
    // Route before touching the query string: an unknown path is 404 no
    // matter what rides behind it. Validating the path parameter first used
    // to shadow the 404 branch, so e.g. "/nope" answered 400 on one request
    // shape and 404 on another.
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
    // Remote-supplied paths join the origin/cache roots downstream; a ".."
    // component here would read (and via cache hydration, write) outside them.
    if (!proto.relOk(rel)) {
        replyStatus(self, fd, "400 Bad Request");
        return;
    }
    // `.cluster` is the discovery control plane, not a model: FUSE hides it
    // (ENOENT lookup) and a GET here would hydrate lease JSON into the piece
    // cache and advertise it via `/have`. Same 404 as an unknown route so
    // the data plane does not confirm the control dir's existence.
    if (proto.relIsCluster(rel)) {
        replyStatus(self, fd, "404 Not Found");
        return;
    }
    // Both data-plane routes time only the reply they actually serve: a
    // request rejected above (including /data's missing or unparsable Range)
    // returns before the defer is armed, so http_completed counts served
    // data-plane requests only, and /ping stays untimed.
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

/// Origin size and identity of a regular file at `rel`, or null after sending
/// the matching error reply. /have and /data share this so a directory
/// cannot 404 on one route and 502 on another, and an unusable st_size stays
/// 502 on every route. Identity rides with the size so a same-size rewrite
/// wipes this node's marks before /have advertises them or /data serves them.
fn originRegular(self: *Server, fd: c_int, rel: []const u8) ?OriginReg {
    var st: sys.c.struct_stat = undefined;
    const rc = self.store.statOrigin(rel, &st);
    if (rc != 0) {
        replyOriginStat(self, fd, rel, rc);
        return null;
    }
    // Same answer for the same resource state: a directory (or any
    // non-regular file) at the path is a miss per the documented status
    // table ("no regular file at path"), not an origin failure. Without this
    // gate the directory's st_size passed the range checks and hydration's
    // pread on the dir fd turned it into a 502 -- one resource, two answers,
    // and fill_err_origin blaming the NFS tier for a client bug.
    if ((st.st_mode & sys.c.S_IFMT) != sys.c.S_IFREG) {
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
        // The fetching peer only sees 500; without this line the serving
        // node's log says nothing about why.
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
            // Fetchers refuse a /have body above max_have_body_bytes, so serving
            // one would open a cache entry, materialize a bitmap past the cap
            // (max_alloc_body_bytes at --piece 1 on a large sparse file), and dupe
            // it for a reply no peer would accept. Refuse before get() so the
            // snapshot cannot land.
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
    // Snapshot the bits under the lock and answer outside it: a stalled peer
    // socket (30s send timeout) must not pin file.mu and freeze local reads,
    // fills, and culls for that file. Use a stack buffer for bitmaps up to
    // 16 KiB (covers files up to 1 TiB at 8 MiB pieces, matching Store.saveBits)
    // so /have probes do not allocate on the heap under file.mu.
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
    // Counted once the 200 is on the wire, Content-Length included: a
    // serving node must be visible in status.json even when every transfer
    // succeeds (http_5xx stays 0). Truncated bodies keep the count and the
    // warn below; the bump is before the body write so a client that has
    // already read the reply cannot race it, matching replyStatus.
    _ = self.store.stats.http_ok.fetchAdd(1, .monotonic);
    _ = self.store.stats.bytes_to_peer.fetchAdd(snap.len, .monotonic);
    // Same whole-body budget streamRange gives /data (see bodyDeadlineFor):
    // SO_SNDTIMEO resets on every drained byte, so a receiver trickling one
    // byte per window could otherwise pin this inflight slot -- thread,
    // socket, and snapshot -- for as long as the trickle continues, and
    // sixteen of those deaden the peer service permanently.
    const deadline_ms = bodyDeadlineFor(self.io, snap.len);
    var done: usize = 0;
    while (done < snap.len) {
        if (!armSndTimeout(self.io, fd, deadline_ms)) {
            std.log.warn("have send budget expired for {s} at {d}/{d} bytes; dropping peer transfer", .{ rel, done, snap.len });
            return;
        }
        const take = @min(snap.len - done, send_chunk_bytes);
        const put = sys.writeAll(fd, snap[done..][0..take]);
        if (put < 0) {
            // The 200 header is already on the wire, so the fetching peer
            // only sees a truncated body; this line is the sender-side trace
            // of why (EPIPE/ECONNRESET for a departed peer, EAGAIN for the
            // budget expiry above).
            std.log.warn("have bits send failed for {s} (errno {d}); dropping peer transfer", .{ rel, -put });
            return;
        }
        done += take;
    }
    sent_complete = true;
}

/// Per-/data-response scratch state: one reusable piece-sized buffer for cold
/// hydration in `hydrateRange`, plus a 64-piece bitmask of pieces freshly
/// admitted from origin in this response so `verifyRange` skips re-reading and
/// re-hashing bytes already hashed at admission under the same `beginXfer`.
/// Allocated lazily on the first missing piece; warm `/data` serves allocate
/// nothing (`verifyRange` stream-hashes at-rest pieces into a stack buffer).
const RangeScratch = struct {
    store: *store_mod.Store,
    hbuf: ?store_mod.Store.HydrateBuf = null,
    /// Cache fd opened in `verifyRange` and reused by `streamRange` under the
    /// same `beginXfer`, avoiding a second `openCache` `file.mu` lock trip.
    cfd: c_int = -1,
    fresh_base: u32 = 0,
    fresh_mask: u64 = 0,
    /// Contiguous freshly-hydrated run `[fresh_run_start, fresh_run_end)`
    /// (`u64` end prevents overflow at `pi == maxInt(u32)`), covering long
    /// cold multi-piece ranges past `fresh_mask`'s 64-piece window with zero
    /// allocations.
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
            // Prior run is fully retained inside `fresh_mask`; start tracking
            // the new contiguous run so a warm prefix + >64 cold suffix stays covered.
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

/// Hydrates every piece the range touches before streaming; unhydrated
/// holes read back as zeros, so a multi-piece range must fill each one.
/// Uses one reusable buffer in `scratch` for every missing piece in the range,
/// allocated only when a covered piece actually lacks its bit: fully-cached
/// ranges skip the allocation. Sends the error reply itself; false means
/// streaming cannot proceed.
fn hydrateRange(self: *Server, fd: c_int, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64, scratch: *RangeScratch) bool {
    const cov = piece.cover(span, file_size, self.store.piece_size);
    if (cov.start >= cov.end) return true;
    // Caller (serveData) already holds xfer: one stamp + geometry/allSet check
    // covers the span. Reject a dead entry or a concurrent resize that changed
    // the covered piece length (otherwise `verifyRange` could hash against a
    // differently sized digest and falsely heal a valid cached piece, or
    // `streamRange` could send sparse hole tails).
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
    // One origin open for every piece this span hydrates (opened lazily
    // on the first missing piece): a fleet-wide /data for a cold file
    // previously paid an NFS open/close per piece.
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
        // Allocate before claiming: nothing but finishPiece removes a
        // filling entry, so an allocation failure after the claim would
        // leave the piece claimed forever and wedge every later filler
        // of it into the claim's retry spin.
        const buf = scratch.get() orelse {
            std.log.warn("hydration buffer alloc failed for {s} piece {d}; replying 500", .{ file.rel, pi });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        };
        if (!origin_opened) {
            origin_fd = self.store.originOpenRead(file.rel);
            origin_opened = true;
        }
        // Claim and completion take separate samples, like the FUSE
        // hydration path: a fill that streamed for minutes must land a
        // fresh recency stamp at completion, not the claim's.
        const cl = self.store.beginFill(file, pi, sys.monoSec(self.io)) catch |err| {
            std.log.warn("fill claim failed for {s} piece {d} ({t}); replying 500", .{ file.rel, pi, err });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        };
        var is_marked = false;
        switch (cl) {
            // A concurrent filler finished while we waited on its claim:
            // revalidate both geometry and bit under file.mu before streaming.
            .filled => is_marked = self.store.pieceReady(file, pi, want_len) == .filled,
            // The entry was forgotten, or a concurrent shrink moved EOF
            // below this piece: refuse with 500 instead of continuing and
            // letting `streamRange` send unhydrated hole zeros behind 206.
            .raced => {
                std.log.warn("piece fill raced forget/shrink for {s} piece {d}; replying 500", .{ file.rel, pi });
                replyStatus(self, fd, "500 Internal Server Error");
                return false;
            },
            .len => |ln| {
                // A concurrent mid-piece shrink narrowed `file.size` below
                // the advertised `file_size`: hydrating only `ln` bytes
                // would leave the tail of this piece as hole zeros in the
                // untruncated `cache_fd` under `xfer`. Abort and reply 500.
                if (ln != want_len) {
                    self.store.abortFill(file, pi, sys.monoSec(self.io));
                    std.log.warn("piece length shrank mid-transfer for {s} piece {d} ({d} != {d}); replying 500", .{ file.rel, pi, ln, want_len });
                    replyStatus(self, fd, "500 Internal Server Error");
                    return false;
                }
                // Same fill accounting as FUSE hydratePiece: a peer-serving
                // origin hydration that never touched a local read used to
                // leave fills_origin and fill_err_* flat while this node
                // hammered NFS on behalf of the fleet.
                const fill_t0 = sys.monoNs(self.io);
                const got = self.store.originPreadFd(file.rel, origin_fd, buf[0..ln], piece.offset(pi, piece_size));
                if (got == @as(isize, @intCast(ln))) {
                    // Origin bytes are the trust root: record their digest
                    // at admit so this node can verify later refills and
                    // its own at-rest bytes before serving them.
                    var h: [piece.digest_len]u8 = undefined;
                    piece.digest(buf[0..ln], &h);
                    const w = self.store.completeFillMarked(file, pi, buf[0..ln], h, sys.monoSec(self.io), &is_marked);
                    if (w != 0) {
                        // The bytes are in hand but the cache fs refused them
                        // (full or failing disk). Falling through to the
                        // !is_marked check would reply 404 and make the
                        // fetching peer believe the path is gone.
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
                    // statOrigin passed, so the file exists: a failed or short
                    // read is an upstream (origin) failure. Reporting 404 here
                    // would make peers believe the path is gone. Log it too:
                    // the 502 alone leaves the local operator no trace of why
                    // hydration failed. A negative result is an errno; a
                    // non-negative short count is not -- same split the FUSE
                    // originFillBuf path already uses.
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
            // completeFillMarked returns 0 on a skipped claim (local write
            // generation mismatch, forget) as well as a landed fill.
            // Treating that as 404 tells the fetching peer the path is
            // gone, the same lie the cache-write-fail branch above
            // already refuses. The origin stat at the top of serveData
            // already proved the file exists.
            std.log.warn("piece unmarked after fill for {s} piece {d}; replying 500", .{ file.rel, pi });
            replyStatus(self, fd, "500 Internal Server Error");
            return false;
        }
    }
    return true;
}

/// Streams [start, start+want) from the cache entry. Zero-copy kernel
/// sendfile, piece-sized chunk at a time; each chunk re-stamps recency so
/// idle-time accounting tracks the transfer. Punch protection is the
/// caller's xfer guard (serveData): stamping alone cannot cover a single
/// chunk that stalls past the cull window. The 206 header is already on
/// the wire here, so any failure must just drop the connection: a second
/// status line would be parsed as body bytes and corrupt the response. The
/// user-space fallback streams fixed chunks so a large range cannot drive a
/// want-sized allocation. `deadline_ms` bounds the whole send (see
/// bodyDeadlineFor): SO_SNDTIMEO resets on every drained byte, so the
/// per-chunk clamp to its remainder is what keeps a dribbling receiver from
/// holding an inflight slot forever. The piece-sized sendfile chunking is
/// load-bearing for that budget: one whole-range `sendfileAll` would loop
/// inside the kernel call with no per-chunk deadline re-check, so a
/// receiver trickling one byte per timeout window could pin the handler
/// past `deadline_ms` indefinitely.
fn streamRange(self: *Server, fd: c_int, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64, pre_cfd: c_int, deadline_ms: i64) void {
    var sent_complete = false;
    defer if (!sent_complete) {
        _ = self.store.stats.http_send_err.fetchAdd(1, .monotonic);
    };
    // Sendfile copies the cache fd, including sparse holes. A range the
    // bitfield cannot name would ship those zeros as a 206 body and the
    // fetching peer would mark them filled. file_size is the origin sample
    // this 206 advertised: reading file.size unlocked races a concurrent
    // truncate and can treat an untracked tail as cacheable.
    const start = span.off;
    const want = span.len;
    const cache_ok = piece.rangeTracked(span, file_size, self.store.piece_size);
    const cfd: c_int = if (!cache_ok) -1 else if (pre_cfd >= 0) pre_cfd else self.store.openCache(file);
    // One monotonic sample for the recency stamps below: per-chunk
    // `monoSec` paid a clock syscall per piece (sendfile path) or per
    // 4 MiB chunk (fallback) to re-stamp the same second -- `touch` itself
    // already no-ops when the second is unchanged, and a transfer that
    // crosses a second boundary stamps that boundary second at its start
    // rather than the end, which only makes the entry look idle at most
    // one second earlier than the per-chunk stamps did. The deadline
    // checks (`armSndTimeout`) keep their own per-chunk samples: they
    // enforce the total body budget, so they must not be hoisted.
    const now_sec = sys.monoSec(self.io);
    if (cfd >= 0) {
        var done: u64 = 0;
        while (done < want) {
            if (!armSndTimeout(self.io, fd, deadline_ms)) {
                std.log.warn("range send budget expired for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, start + done, done, want });
                return;
            }
            file.touch(now_sec);
            const take: usize = @intCast(@min(want - done, @as(u64, self.store.piece_size)));
            const sent = sys.sendfileAll(fd, cfd, start + done, take);
            if (sent != @as(isize, @intCast(take))) {
                // Partial kernel send with bytes already on the wire:
                // resending would duplicate them. Drop the connection and let
                // the peer treat it as a failed fetch. A failed FIRST chunk
                // still falls back to user-space streaming below.
                if (sent > 0 or done > 0) {
                    // The fetching peer only sees a truncated body; this line
                    // is the sender-side trace of where the transfer died. A
                    // negative result is an errno (EAGAIN is the send-timeout
                    // expiry), not a count -- name it as one.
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
        // The 206 header is already on the wire, so the peer only sees a
        // truncated body; this line is the sender-side trace of why.
        std.log.warn("range stream buffer alloc failed for {s}; dropping connection", .{file.rel});
        return;
    };
    defer self.gpa.free(buf);
    var off = start;
    var remaining = want;
    while (remaining > 0) {
        if (!armSndTimeout(self.io, fd, deadline_ms)) {
            std.log.warn("range send budget expired for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, off, want - remaining, want });
            return;
        }
        const take = @min(remaining, buf.len);
        const n = if (cache_ok)
            self.store.readServedClaimed(file, buf[0..take], off, now_sec, null)
        else
            self.store.originPread(file.rel, buf[0..take], off);
        if (n < 0 or @as(u64, @intCast(n)) != take) {
            // Same contract as the sendfile path: the peer sees a truncated
            // body, so the local log must carry where and why. A negative
            // result is an errno, not a count -- name it as one.
            if (n < 0)
                std.log.warn("cache read failed for {s} at offset {d} (errno {d}); dropping peer transfer", .{ file.rel, off, -n })
            else
                std.log.warn("cache short read for {s} at offset {d} ({d}/{d}); dropping peer transfer", .{ file.rel, off, n, take });
            return;
        }
        const w = sys.writeAll(fd, buf[0..take]);
        if (w < 0) {
            // Same contract as the sendfile and short-read paths above: the
            // peer sees a truncated body, so the local log must carry where
            // the transfer died.
            std.log.warn("peer send failed for {s} at offset {d} (errno {d}); dropping peer transfer", .{ file.rel, off, -w });
            return;
        }
        off += take;
        remaining -= take;
    }
    sent_complete = true;
}

/// At-rest integrity pass before a /data reply: every covered piece with a
/// trusted digest is rehashed from the cache fd and compared. A mismatch
/// (hole zeros from a crashed punch, bit rot, local tamper) must not reach
/// the fetching peer -- the peer would mark it filled and the fleet would
/// serve corrupt bytes. The transfer is dropped with a 500 (the peer falls
/// through to its next path, then the origin) and the mismatch is counted
/// in serve_verify_fail so a node whose cache is silently corrupt is
/// visible in status.json. Pieces without a trusted digest (legacy cache
/// entries that predate hashing, or files with no manifest and no origin
/// fill this session) stream as before: their provenance cannot be proven,
/// and refusing them would turn every pre-upgrade cache into a full refill.
fn verifyRange(self: *Server, fd: c_int, file: *store_mod.Store.Cached, span: piece.Span, file_size: u64, scratch: *RangeScratch) bool {
    const cov = piece.cover(span, file_size, self.store.piece_size);
    if (cov.start >= cov.end) return true;
    const piece_size = self.store.piece_size;
    // One monotonic-ms sample for every piece in the range: retry due/not
    // is a function of that instant, not of how long each piece took.
    const now_ms = sys.monoMs(self.io);
    // Stream-hash into a 64 KiB stack chunk instead of allocating a full
    // piece_size buffer (8-256 MiB) on every warm /data serve: eliminates
    // per-request mmap/page-fault/munmap TLB shootdowns while producing
    // bit-exact BLAKE3 digests. Caller (serveData) already holds `beginXfer`.
    var chunk: [64 * 1024]u8 = undefined;
    var cfd: c_int = scratch.cfd;
    var pi = cov.start;
    while (pi < cov.end) : (pi += 1) {
        // Pieces freshly hydrated from origin in `hydrateRange` during this
        // same `beginXfer` transfer were just hashed at admission and cannot
        // have been punched or overwritten under `xfer`.
        if (scratch.isFresh(pi)) continue;
        // verifyExpect may load the origin manifest once per entry size; the
        // serving node must not hold file locks across it, and this loop
        // holds none. It also validates live geometry + piece bit under the
        // same `file.mu` hold and returns `file.writes` alongside the digest
        // so generation-checked `healPieceIfGen` avoids false corruption heals
        // on concurrent same-size rewrites + refills.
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
            // Self-heal only if the entry is still at the verified generation
            // and geometry: a concurrent same-size rewrite, resize + refill, or
            // an earlier verifier's heal + refill under `xfer` changes `writes`,
            // `heal_gen`, or `size` and must not record false at-rest corruption
            // or evict valid replacement bytes.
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
                // RFC 9110 §15.5.17/§14.4: a 416 should carry the selected
                // representation's complete length, so a client can recompute a
                // satisfiable range instead of probing. Falls back to the bare
                // status framing if the header ever fails to render.
                var rbuf: [128]u8 = undefined;
                const r = std.mem.print(&rbuf, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{d}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{size}) catch {
                    replyStatus(self, fd, "416 Range Not Satisfiable");
                    return;
                };
                reply(fd, r);
                return;
            }
            // An end position past the last byte still names a satisfiable range
            // (RFC 9110): it means "to EOF", so clamp instead of refusing. Refusing
            // here would break ordinary HTTP clients asking for the rest of the file;
            // the internal peer protocol always sends exact piece bounds.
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
    // The whole response (hydration plus streaming) is one transfer: hold
    // punchPiece off for its duration. Per-chunk recency stamping alone
    // cannot do this -- one stalled sendfile blocks up to the 30s socket
    // timeout, far past the 10s cull window, and a punch mid-send ships
    // hole zeros that the fetching peer then marks filled. beginXfer takes
    // content_mu so copyIntoCache cannot pwrite under the sendfile.
    const xfer_ep = self.store.beginXferEpoch(file);
    defer self.store.endXferEpoch(file, xfer_ep);
    const want = rg_end -| rg.start +| 1;

    // Per-response scratch: lazily claims one pooled piece-sized buffer only
    // when `hydrateRange` fills a missing piece, caches `cfd` from
    // `verifyRange` for `streamRange`, and carries `fresh_mask` so
    // `verifyRange` skips freshly admitted pieces while stream-hashing older
    // at-rest pieces into a 64 KiB stack chunk (`streamRange` uses sendfile).
    var scratch: RangeScratch = .{ .store = self.store };
    defer scratch.deinit();
    const span: piece.Span = .{ .off = rg.start, .len = want };
    // Ranges extending past `piece.trackedEnd` (either wholly past it or
    // straddling the boundary) bypass the cache and stream straight from
    // origin in `streamRange`; do not pass them into `hydrateRange`/`verifyRange`
    // where `touchRangeMatches` rejects untracked spans with HTTP 500.
    if (piece.rangeTracked(span, size, self.store.piece_size)) {
        if (!hydrateRange(self, fd, file, span, size, &scratch)) return;
        // At-rest verification before the 206 goes on the wire: hydrated pieces
        // were verified at admit, and cached pieces must still match their
        // trusted digest or they are not served (verifyRange replies 500).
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
    // Same as serveHave: the 206 going out is the success this node's
    // http_ok / bytes_to_peer must see, or a busy serving node looks idle
    // in status.json. Counted before the body so a client that has already
    // read the reply cannot race the bump, matching replyStatus.
    _ = self.store.stats.http_ok.fetchAdd(1, .monotonic);
    _ = self.store.stats.bytes_to_peer.fetchAdd(want, .monotonic);

    streamRange(self, fd, file, .{ .off = rg.start, .len = want }, size, scratch.cfd, bodyDeadlineFor(self.io, want));
}

fn reply(fd: c_int, s: []const u8) void {
    _ = sys.writeAll(fd, s);
}

/// Empty-body response; every error path shares this framing. 500 and 502
/// feed the store's http_5xx counter so a failing node is visible in
/// status.json without grepping the journal.
fn replyStatus(self: *Server, fd: c_int, status: []const u8) void {
    if (status.len >= 3 and status[0] == '5')
        _ = self.store.stats.http_5xx.fetchAdd(1, .monotonic);
    if (std.mem.eql(u8, status, "400 Bad Request"))
        _ = self.store.stats.http_malformed.fetchAdd(1, .monotonic);
    var buf: [96]u8 = undefined;
    const res = std.mem.print(&buf, "HTTP/1.1 {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{status}) catch return;
    reply(fd, res);
}

/// 404 when the origin reports the path truly absent, 400 when the path is
/// too long to name any file under the origin root (client input, like the
/// other unsafe-path rejections: a 502 here would feed the http_5xx health
/// gauge and send peers retrying every node for a request that can never
/// succeed), 502 when the origin itself failed (NFS I/O error, stale mount):
/// a fetching peer and an operator must be able to tell a missing file from
/// an unavailable one.
fn replyOriginStat(self: *Server, fd: c_int, rel: []const u8, rc: i32) void {
    if (rc == -sys.c.ENOENT or rc == -sys.c.ENOTDIR) {
        replyStatus(self, fd, "404 Not Found");
    } else if (rc == -sys.c.ENAMETOOLONG) {
        replyStatus(self, fd, "400 Bad Request");
    } else {
        std.log.warn("origin stat failed for {s} (errno {d})", .{ rel, -rc });
        replyStatus(self, fd, "502 Bad Gateway");
    }
}

/// Fetches one /have answer: the peer's cached-piece bitmap plus the piece
/// size its bits are indexed against (X-Piece-Size). A bitmap's bit i names
/// pieces of the SERVER's --piece grid, so without the size on the wire a
/// fleet running mixed piece sizes silently misreads every answer -- bit i
/// covers different byte ranges per node. Absent header (an older peer)
/// reads as 0, meaning unknown; consumers assume alignment for those. An
/// advertised 0 is not unknown: no legal --piece is zero, so it fails the
/// probe like any other malformed grid. A malformed header fails the probe
/// like any other bad reply so failures stay uncached and retried.
///
/// The returned bits are a fresh `gpa` allocation the caller must free with
/// the same `gpa`; the other producers of this type hand back borrowed views.
fn fetchHave(gpa: std.mem.Allocator, io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8) !proto.HaveBits {
    const fd = try sendRequest(io, psk, ip, port, rel, null);
    defer sys.close(fd);
    var head_buf: [8192]u8 = undefined;
    var head_len: usize = 0;
    var total_read: usize = 0;
    try readHeadFull(io, fd, &head_buf, &head_len, &total_read);
    return haveFromHead(gpa, io, fd, &head_buf, head_len, total_read);
}

/// Parses one /have response head (already read, body bytes possibly
/// pipelined behind it in head_buf) and completes the bitmap body. The
/// seam between dialing and parsing so tests can drive replies directly.
fn haveFromHead(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize) !proto.HaveBits {
    return haveFromHeadDeadline(gpa, io, fd, head_buf, head_len, total_read, null);
}

fn haveFromHeadDeadline(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize, deadline_ms: ?i64) !proto.HaveBits {
    const head = head_buf[0..head_len];
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    const status_line = head[0..status_end];
    // Null parse matches the old double-httpStatusIs miss path: HttpStatus,
    // not BadHttp, so fuzz and callers keep the same error contract.
    const status = proto.httpStatusCode(status_line) orelse return error.HttpStatus;
    if (status != 200) {
        // A 404 is a healthy peer answering "not cached here" -- the normal
        // shape of a fleet where replicas differ. It gets its own error so
        // the probe-failure counter can exclude it and stay meaningful;
        // everything else (auth rejected, peer broken, malformed reply)
        // means this node cannot actually talk to the cluster.
        if (status == 404) return error.PeerMiss;
        return error.HttpStatus;
    }
    // Absent X-Piece-Size (an older peer) is unknown (0) and assumed
    // aligned. An advertised 0 is not absence: no legal --piece is zero,
    // so it is malformed like any other bad grid.
    const ps_h, const cl_h = proto.headerGet2(head, "X-Piece-Size", "Content-Length");
    const piece_size: u32 = if (ps_h) |ps_str| blk: {
        const piece_size_n = proto.parseU64Fast(ps_str) orelse return error.BadPieceSize;
        const ps = std.math.cast(u32, piece_size_n) orelse return error.BadPieceSize;
        if (ps == 0) return error.BadPieceSize;
        break :blk ps;
    } else 0;
    // Refuse absurd bitmaps before the allocation instead of letting
    // finishBodyLen honor them up to max_alloc_body_bytes (see
    // max_have_body_bytes). A missing header reads as length 0, matching the
    // zero-length success below. The same 1*DIGIT parser Range uses: a
    // "+16" or "16_0" length is malformed, not a size.
    const cl_str = cl_h orelse "0";
    const declared = proto.parseU64Fast(cl_str) orelse return error.BadContentLength;
    if (declared > max_have_body_bytes) return error.BodyTooLarge;
    const want_len = std.math.cast(usize, declared) orelse return error.BadContentLength;
    const bits = try finishBodyLen(gpa, io, fd, head_buf, head_len, total_read, want_len, null, deadline_ms);
    return .{ .bits = bits, .piece_size = piece_size };
}

/// Dials and sends one GET (/have, or /data when range is set); returns the
/// connected socket with the request already on the wire. One builder for
/// both shapes so URL encoding, bearer auth, and Connection framing cannot
/// drift between them.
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

/// Test-only: the one production fetch is fetchRangeInto, which streams into
/// a caller buffer whose length must match the peer's Content-Length. This
/// reads the body into a buffer sized from the bytes that actually arrive,
/// so a peer that clamps an over-long request still reads back here.
fn fetchRange(gpa: std.mem.Allocator, io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8, start: u64, end: u64) ![]u8 {
    const fd = try sendRequest(io, psk, ip, port, rel, .{ .start = start, .end = end });
    defer sys.close(fd);
    return readRangeBodyAllocDeadline(gpa, io, fd, start, end, null, null);
}

/// Like fetchRange, but streams the body directly into `out` (whose length
/// must match the peer's Content-Length): one fewer piece-sized allocation
/// and copy per fetched piece. Inclusive `range` is named so the start and
/// end cannot swap at the call site.
fn fetchRangeInto(gpa: std.mem.Allocator, io: std.Io, psk: []const u8, ip: []const u8, port: u16, rel: []const u8, range: proto.Range, out: []u8) !void {
    const fd = try sendRequest(io, psk, ip, port, rel, range);
    defer sys.close(fd);
    _ = try readRangeBodyAllocDeadline(gpa, io, fd, range.start, range.end, out, null);
}

/// Binds a 206 body to the range we asked for. Content-Length alone cannot
/// tell piece i from a same-sized window at a different offset (or a 200
/// of the file prefix), and the server already sends Content-Range on
/// every /data success. An over-long request end is clamped at EOF (RFC
/// 9110), so a smaller advertised end is accepted; a start that is not
/// ours, or an end past what we asked, is not.
fn checkRangeReply(head: []const u8, start: u64, end: u64) !u64 {
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    const status_line = head[0..status_end];
    if (!proto.httpStatusIs(status_line, 206)) return error.HttpStatus;
    const cr_h, const cl_h = proto.headerGet2(head, "Content-Range", "Content-Length");
    const cr = cr_h orelse return error.MissingContentRange;
    const r = proto.parseContentRange(cr) orelse return error.BadContentRange;
    if (r.start != start or r.end < start or r.end > end) return error.RangeMismatch;
    // Content-Length is the body the caller will accept; Content-Range is
    // the window those bytes claim to cover. A mismatch would mark a
    // shorter (or longer) body filled under the requested piece bounds.
    // Absent length keeps the same 0 reading finishBodyAlloc uses. A full-u64
    // inclusive span [0, maxInt(u64)] has length 2^64, which cannot match any
    // u64 Content-Length; checked addition rejects it instead of saturating.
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

/// Measured goodput above this is treated as an unmeasurable interval
/// (same as dt_ns <= 0). 1 TB/s is faster than a DRAM copy of a 16 MiB
/// piece, let alone the peer HTTP path; a 1 ns clock tick on that piece
/// is ~1.7e16 B/s, which is finite and would pull the EWMA toward "this
/// path is infinitely fast" the way a 0 ns tick used to pull it toward
/// dead.
const max_sample_bps: f64 = 1e12;

fn rangeBps(bytes: u64, dt_ns: i128) f64 {
    if (dt_ns <= 0) return 0;
    const sec = @as(f64, @floatFromInt(dt_ns)) / 1e9;
    const bps = @as(f64, @floatFromInt(bytes)) / sec;
    if (!std.math.isFinite(bps) or bps > max_sample_bps) return 0;
    return bps;
}

/// Parses "IP" text plus numeric port into a sockaddr_in at the boundary
/// where untrusted address strings meet the kernel socket API.
fn sockaddrV4(ip: []const u8, port: u16, out: *c.struct_sockaddr_in) !void {
    out.* = std.mem.zeroes(c.struct_sockaddr_in);
    out.sin_family = c.AF_INET;
    out.sin_port = std.mem.nativeToBig(u16, port);
    var ipz: [64]u8 = undefined;
    const z = try sys.toZ(&ipz, ip);
    if (c.inet_pton(c.AF_INET, z, &out.sin_addr) != 1) return error.BadIp;
}

/// Connect budget for one dial under an injected deadline (see
/// readHeadFullDeadline): null stamps the full dial_timeout_ms like every
/// production entry point; a live deadline clamps the wait to its remainder;
/// a spent one refuses before any blocking syscall, so a simulator expires
/// the wire round trip at the dial instead of after it.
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
    // Only SO_SNDTIMEO is needed for the outbound request write; readHeadFull
    // arms SO_RCVTIMEO when reading the reply (avoids redundant setsockopt).
    sys.setSockSndTimeout(fd, budget_ms);
    sys.setTcpNoDelay(fd);
    sys.setSockBuffers(fd, sock_buf_bytes);
    // Bounded connect: SO_RCVTIMEO does not cover the dial itself, and a
    // blocking connect to a dead address stalls the fill path for minutes.
    const rc = sys.connectIn(io, fd, &addr, budget_ms);
    if (rc != 0) {
        sys.close(fd);
        // Same split as readHeadFullDeadline: a spent or elapsed budget is
        // ConnectTimeout, not Connect, so a piece-fetch warn names the
        // deadline instead of a refused or unreachable address.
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

/// Completes a response body whose head is already read: validates the
/// status line, lifts pipelined body bytes out of head_buf, enforces
/// Content-Length against out (or allocates), and streams to the deadline.
/// The one body reader every fetch path shares, so the length-matching
/// contract cannot drift between them. head_buf must stay alive for the
/// call; the returned slice never aliases it. Returns `out` when one is
/// supplied (the caller keeps owning it); otherwise a fresh `gpa`
/// allocation the caller frees with the same `gpa`.
fn finishBodyAlloc(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize, out: ?[]u8, deadline_ms: ?i64) ![]u8 {
    const head = head_buf[0..head_len];
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    const status_line = head[0..status_end];
    // Null parse matches the old double-httpStatusIs miss path: HttpStatus.
    const status = proto.httpStatusCode(status_line) orelse return error.HttpStatus;
    if (status != 200 and status != 206) return error.HttpStatus;

    const cl_str = proto.headerGet(head, "Content-Length") orelse "0";
    // A malformed or overflowing length is a broken reply, not a zero-byte
    // one: coercing it to 0 would let e.g. "Content-Length: 16Mi" succeed as
    // an empty body, and the /have caller would then cache an empty bitmap
    // and route every fill away from a healthy peer for the probe TTL. Same
    // policy as haveFromHead's X-Piece-Size parse, and the same 1*DIGIT
    // rule Range uses so a "+16" or "16_0" length cannot size a body.
    // An absent header keeps its legacy 0 reading; the out-length contract
    // below still fails those.
    const want_len_n = proto.parseU64Fast(cl_str) orelse return error.BadContentLength;
    const want_len = std.math.cast(usize, want_len_n) orelse return error.BadContentLength;
    return finishBodyLen(gpa, io, fd, head_buf, head_len, total_read, want_len, out, deadline_ms);
}

/// Streams a response body of already-validated length `want_len` once the
/// caller has validated the status line and parsed Content-Length. Shared by
/// `finishBodyAlloc`, `haveFromHeadDeadline`, and `readRangeBodyAllocDeadline`
/// so `/have` and `/data` replies do not scan and parse the head twice.
fn finishBodyLen(gpa: std.mem.Allocator, io: std.Io, fd: c_int, head_buf: []const u8, head_len: usize, total_read: usize, want_len: usize, out: ?[]u8, deadline_ms: ?i64) ![]u8 {
    // A caller-supplied buffer streams straight into it (no piece-sized
    // allocation and copy per fetch); its length must match exactly. With a
    // matching buffer there is nothing left to allocate, so the size cap
    // below does not apply: piece sizes up to u32 stay fetchable. The match
    // is checked before any early return -- including the zero-length case,
    // or a peer omitting Content-Length would "succeed" without writing a
    // byte and the fetched piece would be marked filled over hole zeros.
    if (out) |supplied| {
        if (supplied.len != want_len) return error.LengthMismatch;
        if (want_len == 0) return supplied[0..0];
    } else {
        // Content-Length is untrusted peer input: refuse absurd bodies
        // instead of letting one bad response drive a giant allocation.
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
            // Undo readHeadFullDeadline's 10 s clamp once when the body
            // actually needs additional socket reads past head_buf.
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
    /// The fill's one edge instant (see probeSlots): fresh answers are put
    /// into the have cache stamped with the same sample the cache-hit
    /// decisions ran on, so every TTL entry this fill writes is a pure
    /// function of the tick's clock sample, never of when each worker
    /// happened to win its slot.
    now_ms: i64,
    next: std.atomic.Value(u32) = .init(0),
};

/// Claims one unprobed group at a time and records its /have answer (null
/// on connection failure; false on a cached 404). Addresses are tried
/// best-first: the first answer wins, so a
/// healthy multi-homed node costs one wire round trip total, and a dead
/// preferred address falls through to the same node's remaining interfaces
/// instead of hiding the whole node behind one unreachable NIC. Successes
/// feed the catalog's short-TTL have cache so later pieces of the same file
/// skip the probe entirely, including a 404 (cached as an empty bitmap).
/// A failed address is counted unless it answered 404 (a healthy peer
/// without the file): without this count, PSK drift or a partitioned peer
/// silently degrades every fill to the origin tier.
fn probeWorker(ctx: *ProbeCtx) void {
    while (true) {
        const t = ctx.next.fetchAdd(1, .monotonic);
        if (t >= ctx.todo.len) return;
        const gi = ctx.todo[t];
        for (ctx.groups[gi]) |pi| {
            const p = ctx.paths[pi];
            const rep = fetchHave(ctx.gpa, ctx.cat.io, ctx.psk, p.ip, p.port, ctx.rel) catch |err| {
                if (err == error.PeerMiss) {
                    // Healthy miss: cache as empty so the next piece of
                    // this file does not re-dial a peer that already said
                    // it has nothing. Connection failures stay uncached.
                    // A 404 proves the peer is reachable again, so it also
                    // clears any probe-down state from earlier failures.
                    ctx.cat.havePut(ctx.rel, p.ip, p.port, &.{}, 0, ctx.now_ms);
                    if (ctx.cat.clearProbeDown(p.ip, p.port))
                        std.log.info("peer {s}:{d} /have probe recovered", .{ p.ip, p.port });
                    ctx.slots[gi] = false;
                    break;
                }
                _ = ctx.stats.probe_err.fetchAdd(1, .monotonic);
                // Edge-triggered like the origin-outage journal: the first
                // failure since the peer answered names address and error
                // class, later ones ride the counter, and a success below
                // logs recovery. Without it a climbing probe_err has no log
                // line explaining which peer is down, PSK-drifted, or wedged
                // -- the read silently degrades to the origin tier.
                if (ctx.cat.noteProbeDown(p.ip, p.port))
                    std.log.warn("peer {s}:{d} /have probe failed for {s}: {t}; fills fall back to origin", .{ p.ip, p.port, ctx.rel, err });
                continue;
            };
            defer ctx.gpa.free(rep.bits);
            if (rep.piece_size != 0 and rep.piece_size != ctx.local_piece_size) {
                // A grid mismatch is a healthy peer on another piece size,
                // not an outage: log once via the non-suppressing edge and
                // never dial-suppress a peer that answers fine.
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

/// Fills slots[] with whether each peer group has piece idx: groups answered
/// by the recent-probe cache skip the wire entirely (haveHas tests the one
/// bit in place, no bitmap copy); the rest are probed concurrently (a serial
/// probe would pay one full connect+request+response round trip per peer
/// before any piece data moves), walking each group's addresses best-first
/// until one answers. slots must be all-null.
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
    // One edge instant for the whole fill: cache-hit decisions across groups
    // share the same clock sample instead of drifting mid-walk, and the
    // probe workers stamp their fresh answers into the have cache with this
    // same sample (see ProbeCtx.now_ms).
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
        // Every address in the group failed a probe inside the backoff
        // window: answer "no piece" without dialing. A sequential fill
        // against a dead peer previously paid one connect per piece.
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
    // Cap at the server's own inflight limit: probing harder than a peer
    // accepts would only buy rejections. Run one worker on this thread so
    // a task is not paid for the last slot.
    //
    // The fan-out goes through the injected Io (std.Io.Group) rather than
    // std.Thread: which peers a fill probes, and in what order their
    // answers land in the have cache, is then decided by the Io's
    // scheduler, so a simulator driving a virtual clock interleaves this
    // walk instead of leaving it to OS thread timing. The daemon's Threaded
    // Io runs the same tasks on its pool.
    const nworkers = @min(todo.items.len, Server.max_inflight);
    var group: std.Io.Group = .init;
    for (0..nworkers -| 1) |_| group.async(cat.io, probeWorker, .{&ctx});
    probeWorker(&ctx);
    // Every task has run by the time await returns, canceled or not, and
    // nothing here requests cancelation: the group is drained, not abandoned.
    group.await(cat.io) catch |err| {
        std.log.warn("probe group await failed for {t}; probe results may be incomplete", .{err});
    };
}

/// Total order for the probe walk inside one peer-id group: higher lease
/// prior first (pathScore with inflight fixed at 0, the pre-probe state),
/// then addrTieLess (ip bytes, then port). The tie-break is
/// what keeps the walk a function of the address set alone: on a cold
/// cluster every path carries the same prior, so without it the first-tried
/// address would be decided by the publisher's getifaddrs order riding in
/// the lease document -- environment enumeration order choosing which NIC
/// gets the wire round trip and the first goodput sample.
fn probeOrderLess(a: discover.Path, b: discover.Path) bool {
    const sa = discover.pathScore(a.ewma_bps, a.hops, 0);
    const sb = discover.pathScore(b.ewma_bps, b.hops, 0);
    if (sa != sb) return sa > sb;
    return discover.addrTieLess(a.ip, a.port, b.ip, b.port);
}

/// Groups snapshot indexes by unique peer id, each group sorted best-first
/// by probeOrderLess, then the outer list by peer id so probe todo does
/// not follow lease-readdir first-seen order. Caller frees the outer slice
/// and every inner group with gpa.
fn groupPathsByPeerId(gpa: std.mem.Allocator, paths: []const discover.Path) ![][]usize {
    // Groups are ArrayLists until the sort below: the old per-element
    // realloc(+1) plus insertion sort paid O(k) allocation/copy and O(k)
    // swaps per address of one peer. Append amortized, then sort each
    // group once by the same total order (probeOrderLess is total over
    // distinct addresses, so the sorted result is identical).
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
    // Outer list in peer-id order so probe todo (and sequential havePut
    // insertion on the single-thread path) is a function of the peer set,
    // never of which lease refresh happened to visit first.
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

/// Snapshot of the catalog reduced to one candidate per lease path, each
/// carrying its node's /have answer for piece idx: peers answered by the
/// recent-probe cache skip the wire; the rest are probed concurrently, one
/// best-first address walk per unique peer id. local_piece_size is this
/// node's grid; a peer whose advertised grid differs answers unusable bits,
/// so its candidates are marked !have rather than routing fills by them.
/// Caller frees the returned slice with gpa.
fn probeCandidates(gpa: std.mem.Allocator, psk: []const u8, cat: *discover.Catalog, rel: []const u8, idx: u32, local_piece_size: u32, stats: *store_mod.Stats) ![]discover.PathCand {
    const paths = try cat.snapshot(gpa);
    defer discover.Catalog.freeSnapshot(gpa, paths);

    // Probing every address of every node would duplicate wire round trips
    // and slots; probing only each node's first lease entry would probe
    // interface enumeration order instead of fabric preference -- on
    // multi-homed hosts that is whichever NIC getifaddrs listed first,
    // which strands every fetch there no matter what pathScore would have
    // picked. The walk keeps one probe per healthy node while letting a down
    // preferred address fall through to that node's remaining interfaces.
    const groups = try groupPathsByPeerId(gpa, paths);
    defer {
        for (groups) |g| gpa.free(g);
        gpa.free(groups);
    }
    // peer_id -> group slot: each group's first index carries the group's
    // peer id by construction (the entry that created the group).
    var group_of: std.StringHashMapUnmanaged(usize) = .empty;
    defer group_of.deinit(gpa);
    for (groups, 0..) |g, gi| {
        try group_of.put(gpa, paths[g[0]].peer_id, gi);
    }

    const slots = try gpa.alloc(?bool, groups.len);
    defer gpa.free(slots);
    @memset(slots, null);

    // One concurrent best-first probe per unique peer id, so a sequential
    // fill of one file probes once per peer per TTL instead of once per piece.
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

/// Fetch from the max-score candidate whose /have bit is set. Sequential
/// fallback (never two sources at once); error.NoPeer means the caller
/// should take the origin. Mutates `cands` (clears .have on a failed fetch)
/// so the same buffer can be retried without rebuilding it.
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
        // Saturating: a caller passing an empty buffer (only possible via an
        // out-of-band truncate race today) must not underflow the range end.
        const range: proto.Range = .{ .start = start, .end = start +| out.len -| 1 };
        const t0 = sys.monoNs(cat.io);
        // Stream the body straight into out: no piece-sized allocation or
        // copy on the fetch path.
        fetchRangeInto(gpa, cat.io, psk, win.ip, win.port, rel, range, out) catch |err| {
            // The loop falls through to the next candidate (then the caller
            // falls back to the origin), but without this line nothing
            // records which dependency failed and why -- the read would
            // simply come back slow from NFS with no trace of the peer that
            // should have served it. Counted here rather than at the caller
            // so "nobody had the piece" (NoPeer with no attempt made) stays
            // out of the failure counters. Edge-triggered like probe_down:
            // the first failure per outage names the peer, later failures
            // ride the fill_err_peer counter so one wedged peer (answering
            // /have but failing every /data) cannot flood the journal with
            // a warn per piece.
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

/// How long a filler waits for another filler's shared probe walk before
/// probing on its own. One walk costs at most a dial timeout per address
/// (`dial_timeout_ms`), so a peer that is down or wedged can hold the claim
/// for seconds while this read stalls behind it. Past the bound the waiter
/// takes the same unclaimed probe `probe_inflight_cap` overflow takes: the
/// work is then done twice, which beats never being done.
const probe_wait_max_ms: i64 = 2_000;

/// Hydrate one piece from the cluster: probe one best-first address walk
/// per peer, then fetch from the max-score path whose /have bit is set.
/// Sequential fallback (never two sources at once); error.NoPeer means the
/// caller should take the origin.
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
    // Sequential fills of one file spend the 2s TTL here after the first
    // piece: every live peer already has a cache line (hit or healthy 404),
    // so there is no snapshot, no grouping, and no probe thread. Concurrent
    // fills of the same file (a large FUSE read covering many pieces, or a
    // TTL expiry under several workers) share one probe walk: without
    // probeTryClaim each worker would /have every peer at once and
    // saturate the 16 inflight slots.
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
            // The previous owner may have populated the cache while we
            // claimed; release immediately before fetching so other waiters
            // do not stall behind our data transfer.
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
            // Probe walk finished and populated have_cache: wake all waiting
            // fillers immediately instead of holding `probe_inflight` across
            // the 8-256 MiB piece transfer.
            if (probe_held) {
                cat.probeRelease(rel);
                probe_held = false;
            }
            return fetchFromCands(gpa, psk, cat, rel, idx, piece_size, out, cands, stats);
        }
        // Another filler of this file owns the walk. Park on `Catalog.probe_cond`
        // through the injected `Io` so this waiter wakes immediately when
        // `probeRelease` finishes instead of sleep-polling, while still honoring
        // `probe_wait_max_ms` if the owner wedges.
        cat.probeWait(rel, remain_ms);
    }
}

test "bodyDeadlineFor survives a want_len past the i64 MiB range" {
    const io = std.testing.io;
    // An origin-reported file size reaches here through serveData's `want`,
    // and a sparse file on the origin sets that size freely. Past 8 EiB the
    // MiB count stops fitting i64; the deadline must saturate, not overflow
    // (a panic under the safety build, a silent wrap to a negative budget in
    // ReleaseFast, which armRcvTimeout/armSndTimeout would then read as
    // already expired).
    // Pin the exact budget delta, not merely `> 0`: a wrap in the MiB
    // multiply or the base add would land on a small positive deadline
    // that still passes `> 0` yet expires a /data serve of a huge sparse
    // file immediately. Delta is the MiB count times the per-MiB budget,
    // plus at most one call's clock drift.
    const empty_before_ms = bodyDeadlineFor(io, 0);
    const huge = std.math.maxInt(u64);
    const deadline_ms = bodyDeadlineFor(io, huge);
    const huge_mibs: i64 = @intCast(huge / (1024 * 1024));
    const grew_huge_ms = deadline_ms - empty_before_ms;
    try std.testing.expect(grew_huge_ms >= huge_mibs * body_deadline_per_mib_ms);
    try std.testing.expect(grew_huge_ms < huge_mibs * body_deadline_per_mib_ms + 1_000);

    // The ordinary path is unchanged: an 8 MiB piece gets the base plus 8s
    // of budget over the same base the empty case gets. monoMs advances
    // between the two calls, so the delta is the budget plus that drift.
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
    // A non-positive elapsed time must yield 0, not inf/NaN. Catalog.updateGoodput
    // ignores that 0 rather than treating it as a real sample (which would
    // pull the EWMA 30% toward zero on a same-ns clock tick).
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, 0));
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, -1));
    // Dual of the 0 ns case: 16 MiB in 1 ns is ~1.7e16 B/s, finite, and
    // would poison pickBest toward this path until tens of real samples
    // decayed the EWMA. Sub-resolution ticks keep the prior.
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, 1));
    // 16 MiB in 160 us is 100 GB/s: inside the cap, so a real fabric-speed
    // sample still updates the EWMA.
    const fabric = rangeBps(16 * 1024 * 1024, 160_000);
    try std.testing.expectEqual(@as(f64, 16 * 1024 * 1024) / 0.00016, fabric);
    try std.testing.expect(fabric <= max_sample_bps);
    // Just past the cap the sample is refused outright (0), not clamped
    // to max_sample_bps: a clamped value would still pull the EWMA toward
    // an unreal rate. Zero bytes is likewise no sample at any elapsed.
    try std.testing.expectEqual(@as(f64, 0), rangeBps(16 * 1024 * 1024, 1_000));
    try std.testing.expectEqual(@as(f64, 0), rangeBps(0, 8_000_000));
}

test "groupPathsByPeerId orders ties by ip and port, never by arrival order" {
    const gpa = std.testing.allocator;
    // One multi-homed node whose lease lists addresses in scrambled order
    // (that order is the publisher's getifaddrs enumeration). Cold-cluster
    // priors are equal, so the probe walk's first-tried address must follow
    // ip/port bytes alone: both arrival permutations below must produce the
    // same per-group walk. Regression: ties used to keep lease arrival
    // order, letting environment enumeration choose which NIC got probed
    // (and the goodput sample) first.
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
    // Outer list is peer-id order ("other" < "spark"), not first-seen.
    // Within spark, highest prior walks first; equal-prior ties break by
    // ip, then port. Both arrival permutations must produce that walk.
    try std.testing.expectEqualSlices(usize, &.{3}, groups1[0]);
    try std.testing.expectEqualSlices(usize, &.{ 0, 1, 2 }, groups1[1]);
    try std.testing.expectEqualSlices(usize, &.{0}, groups2[0]);
    try std.testing.expectEqualSlices(usize, &.{ 3, 2, 1 }, groups2[1]);
}

test "peerAddrText formats the accepted peer address for security logs" {
    // The 401 rejection line names its source: a probing campaign must be
    // attributable after the fact (threat-model.md R8). Loopback and a routable
    // address both format exactly, port included.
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

/// Connected socketpair with `response` already written into fds[0]: a
/// deterministic stand-in for the server side of the fetch* helpers.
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
    // Head and body delivered in one segment: over TCP this coalescing only
    // happens sometimes, so without this test the branch that lifts body
    // bytes out of the header buffer ran by luck, not by assertion.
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
    // A peer answering without Content-Length must fail the fetch rather
    // than silently succeed having written nothing: the caller would mark
    // the piece filled over hole zeros.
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
    // A same-sized window at offset 0 is the wrong piece: Content-Length
    // matches, Content-Range does not. Marking it filled would poison the
    // cache with prefix bytes for a later piece.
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
    // Missing Content-Range on an otherwise well-formed 206 is the same
    // unbound-window case as a mismatched one.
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
    // Content-Range and Content-Length must name the same selected size:
    // a 4-byte body under an 8-byte window would be marked filled as the
    // requested piece.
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
    // Regression: an unparsable or overflowing length used to read as 0, so
    // a 200 reply with e.g. "Content-Length: 16Mi" succeeded as an empty
    // body and fetchHave cached an empty bitmap for the probe TTL, routing
    // every fill away from a healthy peer. It must fail like any other
    // malformed reply so it stays uncached and retried.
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
    // Sign and underscore are parseInt's extras, not RFC 9110 1*DIGIT: the
    // Range parser already refuses them, and a length must not accept what
    // a Range on the same peer would reject.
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
    // Half a request line, then silence: SO_RCVTIMEO alone would hold this
    // connection (and one of 16 inflight slots) until the sender resumes.
    // The total head budget must expire instead.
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
    // Half the promised body, then silence. SO_RCVTIMEO alone resets on the
    // dribble, so the fetch -- and on the fill path, the piece's filling
    // claim every other reader of that piece spins behind -- would hang
    // forever; the total body budget must expire instead.
    const pair = try responsePair("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n1234");
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    const t0 = sys.monoMs(std.testing.io);
    const err = readFlexBodyAllocDeadline(std.testing.allocator, std.testing.io, pair[1], null, t0 + 150);
    try std.testing.expectError(error.BodyTimeout, err);
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "readFlexBodyAllocDeadline and readRangeBodyAllocDeadline keep HeadTimeout" {
    // A spent head budget used to become error.Head at these wrappers, so a
    // piece-fetch warn named a truncated request instead of the deadline that
    // actually fired. The inner reader already distinguishes the two; the
    // wrappers must not collapse them.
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
    // Nothing staged and an already-past budget: the first armRcvTimeout
    // check must refuse before any blocking syscall, so a simulator (or this
    // test) can drive head expiry virtually instead of holding a socket
    // timeout open for sock_timeout_ms.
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
    // Drains exactly the head bytes off the socket, leaving only the bitmap
    // body staged -- the state fetchHave hands to this function.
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
    // Head pre-read exactly like fetchHave leaves it; the bitmap
    // bytes stay staged in the socket behind it.
    {
        // Fully staged reply, expired budget: no further byte may move under
        // a dead budget, even bytes already in the receive buffer -- same
        // rule streamRange applies to the send side.
        const pair = try responsePair(wire);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try drainHead(pair[1], head_len);
        const t0 = sys.monoMs(std.testing.io);
        try std.testing.expectError(error.BodyTimeout, haveFromHeadDeadline(gpa, std.testing.io, pair[1], wire[0..head_len], head_len, head_len, t0 - 1));
    }
    {
        // The identical reply under a live injected budget parses exactly as
        // the real-clock path would: injection changes only when the budget
        // expires, never what a valid answer yields.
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

    // Expired budget: the send must refuse before writing a byte and return
    // immediately instead of holding the inflight slot for a receiver that
    // drains one byte per timeout window (SO_SNDTIMEO resets on every such
    // drain; only the total budget ends the transfer). Expected-path warning
    // kept off the runner's stderr like the sibling fault-tolerance tests.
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
    // Port 0 lets the kernel pick a free ephemeral port: no collision with
    // any modelfs instance (default listen 18080) already running on host.
    try server.bindOne("127.0.0.1", 0);
    try std.testing.expectEqual(@as(usize, 1), server.listen_fds.items.len);
    const bound_port = boundPort(server.listen_fds.items[0]);
    try std.testing.expect(bound_port > 0);
    server.stop();
    try std.testing.expectEqual(@as(usize, 0), server.listen_fds.items.len);
    // stop() must release the port so a restart can bind it; a leaked
    // listener would still occupy the address.
    try server.bindOne("127.0.0.1", bound_port);
    try std.testing.expectEqual(@as(usize, 1), server.listen_fds.items.len);
    try std.testing.expectEqual(bound_port, boundPort(server.listen_fds.items[0]));
    server.stop();
    try std.testing.expectEqual(@as(usize, 0), server.listen_fds.items.len);
}

test "duplicate bind of a live port fails instead of sharing it" {
    // Re-execution guard: starting a second daemon against a port whose
    // first owner still lives must fail loudly (EADDRINUSE), never silently
    // share the port via SO_REUSEPORT and split connections -- typically
    // across two different PSKs -- between old and new process.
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
        while (adopted.isBusy()) sys.sleepMs(std.testing.io, 1);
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
    // The handover blob names the fd to inherit, so both gates the success
    // path above never reaches have their own case: a replacement must not
    // end up serving from a socket that cannot accept, and must not share a
    // port with a still-live daemon.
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

    // A plain socket names fine and is not listening: getsockname alone
    // cannot tell an inherited listener from anything else.
    const plain = sys.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (plain < 0) return error.SkipZigTest;
    defer sys.close(plain);
    var plain_addr = loopbackAddr(0);
    try std.testing.expectEqual(@as(i32, 0), sys.getsockname(plain, &plain_addr));
    try std.testing.expectEqual(error.NotListening, srv.adoptListenFd(plain));
    try std.testing.expectEqual(@as(usize, 0), srv.listen_fds.items.len);

    // SO_REUSEPORT is the split-the-port failure the refusal exists for: the
    // kernel would hand half the connections to a second daemon.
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

    // Kernel-chosen ports everywhere, like every sibling test: nothing here
    // races a fixed default (18080) a modelfs instance may already own.
    // Duplicate port-0 specs name one port as far as the seen-port set is
    // concerned, so they collapse into a single listener instead of two fds
    // fighting over one address.
    var dedup = Server{ .gpa = gpa, .io = std.testing.io, .psk = "secret", .store = undefined };
    defer dedup.stop();
    try dedup.bindAll(&.{ spec(0), spec(0) });
    try std.testing.expectEqual(@as(usize, 1), dedup.listen_fds.items.len);
    const port = boundPort(dedup.listen_fds.items[0]);
    try std.testing.expect(port > 0);

    // A later call appends its own listener instead of resetting the fd
    // registry serve() walks.
    try dedup.bindAll(&.{spec(0)});
    try std.testing.expectEqual(@as(usize, 2), dedup.listen_fds.items.len);

    // A spec naming a live listener's port must fail the whole call loudly
    // like a double daemon start (EADDRINUSE; no SO_REUSEPORT sharing), and
    // add no listener of its own.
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

    // Try fetching /have with wrong PSK. The expected 401 makes the server
    // log its security warning; raising the test log level keeps that one
    // expected line off the runner's stderr (zig build renders any captured
    // stderr as a step-failure block even on green runs). Restored on scope
    // exit so unexpected warnings from later tests still surface.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;
    const err = fetchHave(gpa, std.testing.io, "wrong_secret", "127.0.0.1", port, "foo.bin");
    try std.testing.expectError(error.HttpStatus, err);

    // The rejection must land in the counter status.json publishes -- and
    // only there: a 401 is auth noise, never a node-health 5xx -- or a
    // wrong-PSK prober stays invisible to the operator between ticks.
    // Reading the error reply above proves the handler finished its bump.
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_unauthorized.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_5xx.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
}

test "request bodies are drained: pipelined bytes are not re-waited and replies survive" {
    // The drain runs pre-auth so 401/405 replies survive a close that would
    // otherwise RST them away. Three shapes pinned here:
    // - pipelined: readHeadFull consumed the body bytes in the same read;
    //   the drain must discount them or it stalls the full 10 s budget
    //   re-reading bytes that are already off the socket;
    // - unsent: a declared body the client actually sends is consumed and
    //   the reply still lands;
    // - unauthorized: a body-sending prober still gets its 401.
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

    // Pipelined: head and body in one segment. If the drain re-waited for
    // the consumed bytes, this reply would arrive only after the socket
    // timeout; five seconds means the discount worked.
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

    // Unsent: head declares a body the client sends right after; the drain
    // consumes it and /ping still answers.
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
    // Per-pid base tree (scratchDir) so the traversal target ../secret.txt is
    // a real sibling file of origin (not a shared .zig-cache/tmp/secret.txt
    // other test processes would race on) and one deleteTree cleans all.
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

    // /have and /data with a ".." component must fail at the boundary.
    // The wire carries these percent-encoded (urlEncode escapes "/"), and
    // the server decodes exactly once, so this arrives back as ".." and is
    // refused with 400.
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "../secret.txt"));
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "../secret.txt", 0, 8));
    // Pre-encoded dots survive the single-pass decode as a literal "%2e%2e"
    // filename: no traversal component, so the boundary passes it through
    // and the origin simply misses (404, seen here as PeerMiss). Nothing
    // outside the origin is reachable either way.
    try std.testing.expectError(error.PeerMiss, fetchHave(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "%2e%2e/secret.txt"));
    // Absolute paths are refused too, not silently re-rooted into the origin.
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "correct_secret", "127.0.0.1", port, "/etc/passwd"));
}

test "peer /have and /data hide .cluster the way FUSE does" {
    // A PSK holder used to fetch origin/.cluster/<id>.json through the piece
    // protocol (relOk admits a leading-dot component), hydrating lease JSON
    // into the cache and advertising it via /have. FUSE lookup is ENOENT;
    // the data plane must match, even when the lease file is a regular file
    // the origin would otherwise serve.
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
    // Prefix, not substring: a model named .clusterfoo is a regular origin
    // file and must still be reachable through /have.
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
    // Missing Range on a cluster path is still 404, not 400: the resource
    // is not a piece, so the Range gate never runs.
    var norange = try roundTrip(port, "GET /data?path=.cluster HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer norange.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, norange.items, "HTTP/1.1 404 Not Found\r\n"));
    var model = try roundTrip(port, "GET /have?path=.clusterfoo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
    defer model.deinit(gpa);
    try std.testing.expect(std.mem.startsWith(u8, model.items, "HTTP/1.1 200 OK\r\n"));
    // Percent-encoded leading dot is still the control dir after decodePath;
    // hiding only the literal spelling would let a PSK holder hydrate leases.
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

    // A symlink loop under the origin makes stat of everything beneath it
    // fail with ELOOP deterministically (works even as root): an origin-side
    // failure, not a miss. deleteTree unlinks the link without following it.
    var lb: [192]u8 = undefined;
    var tz: [192]u8 = undefined;
    var lz: [192]u8 = undefined;
    const loop_fp = try std.mem.print(&lb, "{s}/loop", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), c.symlink(try sys.toZ(&tz, "loop"), try sys.toZ(&lz, loop_fp)));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // Expected-path warning from replyOriginStat; keep it off the runner's
    // stderr like sibling fault-tolerance tests do. Restored on scope exit.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    // /have and /data must report the origin as unavailable (502,
    // surfacing here as HttpStatus), never as a healthy miss: a fetching
    // peer and an operator must be able to tell "nobody has this file" from
    // "the origin is broken" -- fillFromPeers keys probe_err and its
    // fallback tier on exactly this distinction.
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "loop/x.bin"));
    try std.testing.expectError(error.HttpStatus, fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", port, "loop/x.bin", 0, 8));

    // Both failures are server-side trouble: each must land in the
    // http_5xx counter status.json publishes (one per reply, bumped before
    // the head the client above already read), or an origin outage is
    // indistinguishable from ordinary traffic between discovery ticks.
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_5xx.load(.monotonic));

    // A genuinely absent path stays a healthy miss (404 => PeerMiss), the
    // shape fillFromPeers relies on to keep probe_err clean on skewed fleets.
    try std.testing.expectError(error.PeerMiss, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "gone.bin"));

    // The healthy miss must not have fed the failure gauge: 404s are fleet
    // skew, not broken nodes.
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

    // The longest rel the request boundary can carry (decodePath's buffer
    // cap): relOk-clean bytes that can never name a file because the joined
    // origin path exceeds PATH_MAX. That is client input -- the same family
    // as ".." and absolute paths -- so both data endpoints must answer 400,
    // not 502: a server-failure code here would bump the http_5xx health
    // counter and send the fetching peer retrying every node for a request
    // that can never succeed.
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
    // And none of the replies may pollute the 5xx health gauge status.json
    // publishes: nothing server-side failed here.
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

    // Co-tenant plants steal.bin -> secret.txt inside the shared origin:
    // serving it would hand out the link's client-local target bytes (and
    // cache them) on every node that answers a peer fetch for that name.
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

    // statOrigin's S_IFLNK sample fails both routes' regular-file gate: both
    // answer like any absent path (/have => 404 => PeerMiss here; /data's
    // client folds every non-success status into HttpStatus), and no byte of
    // the target may come back or land in the local cache. The zeroed 5xx
    // counter below pins "healthy miss", not an origin failure.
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

/// Loopback client address for a test dial: one construction so the
/// 127.0.0.1 spelling and byte orders cannot drift between call sites.
fn loopbackAddr(port: u16) c.struct_sockaddr_in {
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = std.mem.nativeToBig(u16, port);
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x7F000001); // 127.0.0.1
    return addr;
}

/// Reserves a kernel-picked free loopback TCP port and releases it, for tests
/// that need a port dialing fails on: a hardcoded one would break on any host
/// where a real service already holds it.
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

/// Test harness: one Store plus a Server bound to an ephemeral kernel-picked
/// port with its accept loop running. Heap-allocated so the Server's store
/// pointer stays valid across the return. stop() is the single shutdown
/// path: signal, shut the listener down so accept() wakes, join the accept
/// thread, then release the store.
const TestServer = struct {
    gpa: std.mem.Allocator,
    store: store_mod.Store,
    server: Server,
    accept_thread: ?std.Thread = null,

    fn start(gpa: std.mem.Allocator, origin: []const u8, cache: []const u8, piece_size: u32, psk: []const u8) !*TestServer {
        // stop() is the single destruction path (it ends in gpa.destroy), so
        // cleanup after it is registered must go through stop() alone: a
        // parallel destroy errdefer would double-free on the first failure
        // past that point. Nothing between create and registration can fail.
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
        // Signal before shutdown: the bare join would otherwise block forever
        // in accept() and mask whatever error brought us here.
        self.server.running.store(false, .release);
        for (self.server.listen_fds.items) |fd| _ = c.shutdown(fd, c.SHUT_RDWR);
        if (self.accept_thread) |t| t.join();
        self.server.closePool();
        // Drain connection handlers and pool workers before freeing what they
        // reference (the same order as State.deinit): a worker still inside
        // serveData/serveHave or waking on pool_cond would otherwise touch
        // State, Store, and Server through the TestServer struct the destroy
        // below frees. Bounded so a wedged handler cannot hang the runner.
        //
        // The bound is a real deadline, not a retry count, and on expiry the
        // whole struct is leaked rather than freed. A 3 s cap here was
        // shorter than a legitimate handler: a /data serve of a large range
        // hydrates its pieces from the origin first, and under a loaded test
        // runner that outlived the cap, so the destroy below handed a running
        // thread a freed Store. That is the segfault State.deinit already
        // refuses to commit, and the leak is the same policy: process exit
        // reclaims it, and a leaked struct cannot corrupt the next test.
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
    // A spent budget must refuse at the dial stage itself, before the socket
    // even exists, so a test (or any simulator driving virtual deadlines)
    // can expire a connect without connect(2) ever running against a real
    // address. Named ConnectTimeout like HeadTimeout, not Connect: the
    // fetch warn must say the budget fired, not that the peer refused.
    const t0 = sys.monoMs(std.testing.io);
    const err = dial(std.testing.io, "10.255.255.255", 18080, t0 - 1);
    try std.testing.expectError(error.ConnectTimeout, err);
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

test "dial clamps the connect wait to an injected budget's remainder" {
    // Unroutable RFC1918 sink (same shape as sys.zig's connectIn bound test;
    // a sandboxed fast refusal also satisfies rc != 0). Without the clamp
    // this dial would hold the fill path for the full dial_timeout_ms no
    // matter what budget the caller injected; with it, expiry lands with the
    // deadline instead of after the steady-state window.
    const t0 = sys.monoMs(std.testing.io);
    const err = dial(std.testing.io, "10.255.255.255", 18080, t0 + 250);
    if (err) |_| {
        try std.testing.expect(false);
    } else |e| {
        try std.testing.expect(e == error.Connect or e == error.ConnectTimeout);
    }
    try std.testing.expect(sys.monoMs(std.testing.io) - t0 <= 2000);
}

/// One raw request over its own connection; returns everything the server
/// wrote until it closed the socket (every reply here carries
/// "Connection: close"). Read failures surface so a hung handler fails the
/// test on the client socket timeout instead of hanging the runner.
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

    // A completed head whose request line names no target ("HELP") is the
    // scanner noise the timeout and oversize paths count; it must land in
    // http_malformed too instead of dropping invisibly.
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

    // Same counter on its other bump site: a head that fills the handler's
    // buffer without ever completing (no "\r\n\r\n" anywhere) is scanner
    // noise too. Sized to handleConn's own head budget so the test tracks
    // it; every byte lands before the server can close (it must consume all
    // of them to hit the limit), so no late write races the close. EOF ends
    // the drain like above; a reset from the closed socket surfaces as an
    // error instead.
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

    // The /have body is the raw cache bitfield: bit i names piece i, one
    // byte per eight pieces. The X-Piece-Size header names the grid those
    // bits are indexed against, so a fetcher running a different --piece
    // can tell the answer apart from its own; fillFromPeers' candidate
    // "have" decisions are computed from exactly these bytes.
    const rep = try fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", port, "bits.bin");
    defer gpa.free(rep.bits);
    try std.testing.expectEqual(@as(usize, 1), rep.bits.len);
    try std.testing.expectEqual(@as(u8, 0b00000011), rep.bits[0]);
    try std.testing.expectEqual(@as(u32, 16), rep.piece_size);
    // Serving path used to leave status.json looking idle: one /data 206
    // (32 body bytes, two origin hydrations) plus one /have 200 (1-byte
    // bitmap) must land in http_ok / bytes_to_peer / fills_origin.
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_ok.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 33), srv.store.stats.bytes_to_peer.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 2), srv.store.stats.fills_origin.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 32), srv.store.stats.bytes_from_origin.load(.monotonic));
    // Data-plane replies are timed; /ping's http_nanos==0 is only
    // meaningful if these transfers actually move the counter.
    try std.testing.expect(srv.store.stats.http_nanos.load(.monotonic) > 0);

    // A directory at the requested path is a miss (404), same as ENOENT:
    // /have advertises regular files only.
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
    var fz: [sys.c.PATH_MAX]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/huge.bin", .{origin_d});
    const z = try sys.toZ(&fz, fp);
    const ofd = sys.open(z, sys.c.O_CREAT | sys.c.O_RDWR | sys.c.O_NOFOLLOW, 0o644);
    try std.testing.expect(ofd >= 0);
    try std.testing.expectEqual(@as(i32, 0), sys.ftruncate(ofd, nbits));
    try std.testing.expectEqual(@as(i32, 0), sys.closeWrite(ofd));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 1, "secret");
    defer srv.stop();
    try std.testing.expectError(error.HttpStatus, fetchHave(gpa, std.testing.io, "secret", "127.0.0.1", srv.port(), "huge.bin"));
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_5xx.load(.monotonic));
    // The bound fires before cacheEntry/get: a miss here would have allocated
    // the 16 MiB+ bitfield the fetcher already refuses.
    try std.testing.expectEqual(@as(usize, 0), srv.store.files.count());
}

test "fetchHave surfaces the advertised piece size and rejects malformed ones" {
    const gpa = std.testing.allocator;
    // haveFromHead is fetchHave minus the dial: replies are driven through a
    // socketpair like every other response-parser test here.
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
    // A healthy peer answering "not cached here" is its own outcome, distinct
    // from broken peers so the probe-failure counter can exclude it.
    {
        const head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.PeerMiss, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // A malformed header fails the probe like any other bad reply so it is
    // never cached and retried on the next piece.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-Piece-Size: huge\r\nConnection: close\r\n\r\nz";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BadPieceSize, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
    }
    // Same 1*DIGIT rule as Content-Length and Range: a signed or grouped
    // grid is malformed, not "unknown" (0) and not a real piece size.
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
    // An advertised 0 is not "unknown": unknown is the header missing.
    // --piece 0 is refused at mount, so 0 on the wire is a bad grid.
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
    // A truthful /have body is bytesLen(pieces) -- KiB-scale for any real
    // model. A peer-chosen Content-Length one byte past max_have_body_bytes
    // must fail the probe at parse time: finishBodyAlloc would otherwise
    // honor it up to max_alloc_body_bytes, and havePut caches the answer,
    // pinning the allocation in the probe cache past the probe itself.
    // Under the bound the body readers behave as every sibling test above
    // pins (small bodies parse, missing bytes fail ReadIncomplete), so only
    // the refusal needs its own case here.
    {
        const head = "HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\nX-Piece-Size: 16777216\r\nConnection: close\r\n\r\n";
        const pair = try responsePair(head);
        defer sys.close(pair[0]);
        defer sys.close(pair[1]);
        try std.testing.expectError(error.BodyTooLarge, haveFromHead(gpa, std.testing.io, pair[1], head, head.len, head.len));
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

    // /ping is the liveness probe: 200 with body "ok", typed like every
    // other success reply here.
    {
        var res = try roundTrip(port, "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.find(u8, res.items, "Content-Type: text/plain\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, res.items, "\r\n\r\nok"));
        // /ping is liveness, not a piece transfer: it must not inflate http_ok
        // or http_nanos (a health-check poll must not fire an idle tick).
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_nanos.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_completed.load(.monotonic));
    }
    // A non-GET method is refused even with valid auth, and the refusal
    // names what the resource accepts (RFC 9110 §15.5.5).
    {
        var res = try roundTrip(port, "POST /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer secret\r\nConnection: close\r\n\r\n");
        defer res.deinit(gpa);
        try std.testing.expect(std.mem.startsWith(u8, res.items, "HTTP/1.1 405 Method Not Allowed\r\n"));
        try std.testing.expect(std.mem.find(u8, res.items, "Allow: GET\r\n") != null);
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_405.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_ok.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), srv.store.stats.http_unauthorized.load(.monotonic));
    }
    // A method carrying CR/LF is still 405 (the reply never echoes it) and
    // still counts; the journal goes through displayName so the raw token
    // cannot split a log line. The warn is suppressed here the way the 401
    // path already is.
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
    // A missing bearer token is a 401 that names the scheme to retry with
    // (RFC 9110 §15.5.2). The expected rejection warning stays off the
    // runner's stderr like sibling fault-tolerance tests. Auth is checked
    // before the method gate, so an unauthenticated POST is the same 401
    // (not a 405 that would advertise GET as the only verb).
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
        // Auth runs before the method gate: both missing-bearer requests
        // count as 401, and the earlier 405s (POST, then the CR/LF method)
        // must not move.
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_unauthorized.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 2), srv.store.stats.http_405.load(.monotonic));
    }
    // Unknown paths are 404 regardless of the query string behind them.
    // Regression: routing used to run after path-parameter decoding, so an
    // unknown path without a decodable ?path= answered 400 while the same
    // path with one answered 404 -- two answers for one resource state.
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
    // A routed path without its ?path= parameter is a client error answered
    // before any storage touch, not a 404 and not a crash. /data is the same
    // even when a Range is present: missing path is not a missing Range.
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
            // Dual of /ping above: a data-plane 206 must count in http_ok
            // and http_nanos, or ping's zeros would still pass if every
            // reply skipped those counters.
            try std.testing.expectEqual(@as(u64, 1), srv.store.stats.http_ok.load(.monotonic));
            try std.testing.expect(srv.store.stats.http_nanos.load(.monotonic) > 0);
        }
        // A directory at the path is the same miss /have reports (404), not
        // an origin failure (502): hydration's pread on the dir fd must never
        // be reached. Regression: serveData skipped the regular-file gate.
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

    // Regression: when the origin read succeeded but the cache fs refused the
    // bytes, the unset bit fell through to a 404 -- telling the fetching
    // peer the path was gone -- with no log.
    var pattern: [16]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @truncate(i *% 53);
    var fbuf: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const fp = try std.mem.print(&fbuf, "{s}/ro.bin", .{origin_d});
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(try sys.toZ(&fz, fp), &pattern));

    const srv = try TestServer.start(gpa, origin_d, cache_d, 16, "secret");
    defer srv.stop();
    const port = srv.port();

    // Directory at the cache data path: openCache's O_RDWR|O_CREAT fails
    // EISDIR for every uid (root's DAC_OVERRIDE cannot open a directory
    // for writing). A 0444 file used to skip this case as root and leave
    // the 500-vs-404 regression untested in root containers and VMs.
    try std.testing.expectEqual(@as(i32, 0), srv.store.ensureLayout());
    var dbuf: [sys.c.PATH_MAX]u8 = undefined;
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
    // The same event feeds the http_5xx counter status.json publishes (the
    // bump precedes the head this client just read): a cache tier refusing
    // hydrated bytes must be visible without journal access. The fill-tier
    // counter must move too -- this is an origin hydration the cache then
    // refused, not a FUSE read, and used to leave fill_err_cache flat.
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
    // serve() blocks joining its accept loops; the join below must return
    // promptly once stop() signals and shuts the listeners down. Regression:
    // an append failure used to strand an accept loop detached from this
    // join, unsupervised past shutdown.
    const t = try std.Thread.spawn(.{}, Server.serve, .{&server});
    server.stop();
    t.join();
    // Every accept loop serve() started must be gone now, not merely joined
    // from serve's own bookkeeping: the regression this guards (an append
    // failure stranding a loop beyond the join-all) used to leave serve's
    // return and this join both clean while the loop kept running.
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
    // A fd number that is not open makes accept fail with EBADF every time.
    // Regression: the loop used to retry that forever at 50 Hz with the port
    // silently unserved; it must return so the failure stays observable.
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

    // More idle connections than the cap, none sending a head: admitted
    // handlers park on their head read until their clients close below, and
    // every connection beyond the cap must be closed outright. The
    // claim-then-check atomic decides which ones; only the count matters.
    const n_conns: usize = Server.max_inflight + 8;
    var fds: [n_conns]c_int = undefined;
    var addr = loopbackAddr(srv.port());
    for (&fds) |*fd| {
        fd.* = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
        try std.testing.expect(fd.* >= 0);
        try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, fd.*, &addr, 5000));
    }
    defer for (&fds) |fd| sys.close(fd);

    // Rejected connections see EOF as soon as the accept loop claims them;
    // bounded retries absorb scheduler delay without masking a regression
    // (a missing or miscounted cap leaves every socket open).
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

test "serveData serves ranges beyond the old 64MiB transfer cap" {
    const gpa = std.testing.allocator;
    var ob: [128]u8 = undefined;
    var cb: [128]u8 = undefined;
    const origin_d = try sys.scratchDir(&ob, "modelfs-srv-o-big");
    defer sys.deleteTree(std.testing.io, origin_d);
    const cache_d = try sys.scratchDir(&cb, "modelfs-srv-c-big");
    defer sys.deleteTree(std.testing.io, cache_d);

    // Sparse 70MiB origin file (5 pieces at 16MiB). Regression: any range
    // above 64MiB was answered 416, silently disabling the peer tier for
    // --piece sizes beyond it (the config still accepts them).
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

    // Regression: serving a cached range over sendfile left last_access
    // ancient, so cullBatch could punch a piece mid-stream and ship hole zeros
    // that the fetching peer then marked filled.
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

    // A deeply nested non-ASCII rel: each "é/" component is 3 raw bytes but
    // 9 percent-encoded bytes (%C3%A9%2F), so ~1000 components push the
    // request line past the old 8 KiB server head budget while staying
    // inside sendRequest's documented maximum (and PATH_MAX joins).
    var rel_buf: [4096]u8 = undefined;
    var rl: usize = 0;
    while (rl + "f.bin".len + 3 <= 3000) : (rl += 3) {
        @memcpy(rel_buf[rl..][0..3], "\xc3\xa9/");
    }
    @memcpy(rel_buf[rl..][0.."f.bin".len], "f.bin");
    rl += "f.bin".len;
    const rel = rel_buf[0..rl];
    try std.testing.expect(proto.relOk(rel));

    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
    const fp = try sys.joinZ(&pbuf, origin_d, rel);
    try std.testing.expectEqual(@as(i32, 0), sys.mkdirAll(sys.parentOf(std.mem.span(fp)), 0o755));
    const body = "payload";
    try std.testing.expectEqual(@as(i32, 0), sys.writeFile(fp, body));

    // A loadPsk-maximum secret rides along: the request frame must carry
    // the escaped PATH_MAX rel AND a proto.max_psk_bytes token together.
    // Regression: the builder budgeted only fixed overhead past the encoded
    // path, so exactly this combination overflowed sendRequest and silently
    // disabled the peer tier for nodes with long secrets.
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

    // The 416 names the complete length (RFC 9110 §15.5.17/§14.4) so a
    // client can recompute a satisfiable range instead of probing.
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

    // Two candidates in path order: one whose origin lacks the file (/have
    // fails there), one that has it. The concurrent probe must mark the
    // first !have and stream the piece from the second.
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
    // The empty peer answered /have with a healthy 404 (PeerMiss): a normal
    // fleet miss, never a probe failure. The counter must stay at zero here
    // or it would cry wolf on every replica-skewed cluster.
    try std.testing.expectEqual(@as(u64, 0), srv.store.stats.probe_err.load(.monotonic));
    // That 404 is cached as an empty bitmap so the next piece does not
    // re-dial a peer that already said it has nothing. haveHas is false,
    // not null: null would send the next fill back onto the wire.
    const t_hit = sys.monoMs(cat.io);
    try std.testing.expectEqual(@as(?bool, false), cat.haveHas("one.bin", "127.0.0.1", port2, 0, 16, t_hit));
    try std.testing.expectEqual(@as(?bool, true), cat.haveHas("one.bin", "127.0.0.1", port, 0, 16, t_hit));

    // Regression: a zero-length out (reachable only when a truncate raced
    // hydration) must fail cleanly instead of underflowing the requested
    // range end and aborting the daemon. The winning peer answers 206 with
    // Content-Length 1 against a 0-byte destination, the fetch fails with
    // LengthMismatch, and the candidate loop drains to NoPeer. The failed
    // attempt now also logs its warn; raising the print threshold keeps
    // that expected line off the runner's stderr. Restored on scope exit.
    {
        const prev_log_level = std.testing.log_level;
        std.testing.log_level = .err;
        defer std.testing.log_level = prev_log_level;
        try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "one.bin", 0, 16, &.{}, &srv.store.stats));
        // An attempted-and-failed transfer lands in the error counters that
        // status.json publishes; a benign NoPeer with no attempt (the
        // missing.bin case below) must not.
        try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));
    }
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));

    // No candidate has the piece: NoPeer surfaces (caller falls back to NFS).
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "missing.bin", 0, 16, &out, &srv.store.stats));
    try std.testing.expectEqual(@as(u64, 1), srv.store.stats.fill_err_peer.load(.monotonic));
    // Both 404s are cached: a second fill of the same missing path must
    // not re-probe (probe_err stays 0) and must still return NoPeer with
    // no fetch attempt (fill_err_peer stays 1).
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

    // The probe failure must land in the counter status.json publishes:
    // without it a PSK drift or a partitioned peer silently degrades every
    // fill to the origin tier while reads keep succeeding.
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

    // A claim this fill cannot take and whose owner never comes back: the
    // walk it names is not going to populate the have cache. Unbounded, the
    // yield loop below spins on the catalog locks until the process does,
    // and the read never returns. The waiter must fall through to its own
    // probe, exactly as probe_inflight_cap overflow already does, and fail
    // the piece the way a peer that is simply down fails it.
    try std.testing.expectEqual(discover.Catalog.ProbeClaim.claimed, cat.probeTryClaim("x.bin"));
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.NoPeer, fillFromPeers(gpa, "secret", &cat, "x.bin", 0, 16, &out, &st.stats));
    try std.testing.expectEqual(@as(u64, 1), st.stats.probe_err.load(.monotonic));
    // The other filler's claim is still its own: giving up on waiting is not
    // giving up its line, and this fill took none to release.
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

    // Misaligned peer: same origin file cached on a 64M grid, listed first.
    // Its bitmap's bit 0 covers bytes 0..64M of its grid while ours covers
    // 0..16M, so consulting it would route fills by bits that mean different
    // byte ranges per node; it must read as no-answer instead.
    var mb: [128]u8 = undefined;
    const cache_mis = try sys.scratchDir(&mb, "modelfs-ffp-c-mis");
    defer sys.deleteTree(std.testing.io, cache_mis);
    const srv_mis = try TestServer.start(gpa, origin_d, cache_mis, 64 * 1024 * 1024, "secret");
    defer srv_mis.stop();
    const warm = try fetchRange(gpa, std.testing.io, "secret", "127.0.0.1", srv_mis.port(), "grid.bin", 0, 15);
    gpa.free(warm);

    // Aligned peer on our own grid, serving identical bytes from the shared
    // origin: despite the misaligned peer listing first, this one serves.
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

    // Five holding peers (one warmed piece each) and one dead peer, each a
    // distinct peer id so each is its own probe group. Holders answer true
    // and land in the have cache; the dead group must end null with no
    // cache line, so a group skipped by the fan-out (still null, no cache
    // line after a holder answer) or replayed (double probe error on the
    // dead peer) shows instead.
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

    // Every group probed exactly once: holders answer true, the dead one
    // ends null (no answer), and exactly one probe error was counted for
    // the dead address. A dropped group stays null or never reaches the
    // have cache; a replayed group double-counts the dead peer's error.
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

/// Connected socketpair with `wire` already written into fds[0]: a
/// deterministic stand-in for the peer side of the response parsers. False
/// when the pair could not be created or the bytes could not be staged.
fn stageWire(wire: []const u8, out: *[2]c_int) bool {
    out.* = .{ -1, -1 };
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, out) != 0) return false;
    const staged = sys.writeAll(out[0], wire) == @as(isize, @intCast(wire.len));
    sys.close(out[0]);
    return staged;
}

/// Alias of `proto.refDigitsU64` (see its doc in src/proto.zig); peer.zig
/// carries no second copy.
const refDigitsU64 = proto.refDigitsU64;
/// Independent restatement of HaveBits.hasPiece: a mismatched advertised
/// grid is no-answer, and bit `idx` is packed little-endian (bit 0 of
/// byte 0) with an index past the slice unset. Digit-shift math instead
/// of piece.bitIsSet so a corrupted packing helper cannot self-confirm.
fn refHasPiece(bits: []const u8, piece_size: u32, idx: u32, local_piece_size: u32) bool {
    if (piece_size != 0 and piece_size != local_piece_size) return false;
    const byte_i = @divFloor(@as(usize, idx), 8);
    if (byte_i >= bits.len) return false;
    return bits[byte_i] & (@as(u8, 1) << @intCast(idx % 8)) != 0;
}

/// Alias of `proto.refHttpStatusIs` (see its doc in src/proto.zig); peer.zig
/// carries no second copy.
const refHttpStatusIs = proto.refHttpStatusIs;

/// Independent restatement of checkRangeReply: 206 required (exactly 3
/// digits), first Content-Range header parsed with digit-only integers,
/// start must equal the request, advertised end must sit in [start, request
/// end], and Content-Length (missing reads as 0) must equal the selected
/// window size.
fn refCheckRangeReply(head: []const u8, start: u64, end: u64) !void {
    const status_end = std.mem.find(u8, head, "\r\n") orelse return error.BadHttp;
    if (!refHttpStatusIs(head[0..status_end], 206)) return error.HttpStatus;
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
    const a = refDigitsU64(body[0..dash]) orelse return error.BadContentRange;
    const b = refDigitsU64(rest[0..slash]) orelse return error.BadContentRange;
    if (b < a) return error.BadContentRange;
    const complete_s = rest[slash + 1 ..];
    if (!(complete_s.len == 1 and complete_s[0] == '*')) {
        const complete = refDigitsU64(complete_s) orelse return error.BadContentRange;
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
    const cl = refDigitsU64(cl_str) orelse return error.BadContentLength;
    const want = std.math.add(u64, b - a, 1) catch return error.LengthMismatch;
    if (cl != want) return error.LengthMismatch;
}

fn fuzzHaveReplyOne(_: void, smith: *std.testing.Smith) anyerror!void {
    const gpa = std.testing.allocator;
    var wire_buf: [2048]u8 = undefined;
    const wire = wire_buf[0..smith.slice(&wire_buf)];

    // fetchHave leg: the bitmap answer rides an allocation sized by
    // Content-Length. A reply this parser rejects skips the assertions that
    // need a parsed value; the out-buffer leg below still runs on every input.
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
                    try std.testing.expect(refHttpStatusIs(head[0..status_end], 200));
                    try std.testing.expect(!refHttpStatusIs(head[0..status_end], 206));
                    try std.testing.expect(!refHttpStatusIs(head[0..status_end], 404));
                    const cl_str, const ps_str = proto.headerGet2(head, "Content-Length", "X-Piece-Size");
                    const want_len = std.math.cast(usize, proto.parseU64Fast(cl_str orelse "0") orelse 0) orelse 0;
                    try std.testing.expectEqual(want_len, rep.bits.len);
                    try std.testing.expect(total_read >= head_len + rep.bits.len);
                    try std.testing.expectEqualSlices(u8, wire[head_len..][0..rep.bits.len], rep.bits);
                    const ps = ps_str orelse "0";
                    const ps_n = proto.parseU64Fast(ps) orelse return error.TestUnexpectedResult;
                    try std.testing.expectEqual(std.math.cast(u32, ps_n) orelse return error.TestUnexpectedResult, rep.piece_size);
                    // hasPiece is the fill-routing trust boundary: a
                    // misaligned advertised grid cannot look like a hit,
                    // and an index past the bitmap stays unset. Fixed
                    // indices so existing corpus field mapping is unchanged.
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

    // /data fetch leg (fetchRangeInto): the same wire against a
    // caller-supplied destination whose length must match Content-Length
    // exactly -- the piece-fill trust boundary where a fetched piece may be
    // marked filled only over bytes actually received. Runs on every input,
    // including replies the /have leg rejects.
    {
        var dest_fds: [2]c_int = undefined;
        defer sys.close(dest_fds[1]);
        if (stageWire(wire, &dest_fds)) {
            var dest_head_buf: [8192]u8 = undefined;
            var dest_head_len: usize = 0;
            var dest_total: usize = 0;
            if (readHeadFull(std.testing.io, dest_fds[1], &dest_head_buf, &dest_head_len, &dest_total)) |_| {
                const dest_head = dest_head_buf[0..dest_head_len];
                // Content-Range binding is the /data trust boundary:
                // checkRangeReply decides whether fetched bytes may be
                // marked filled. The body-reader assertions below stay
                // independent of it.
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
                    refHttpStatusIs(dest_head[0..status_end], 200),
                    proto.httpStatusIs(dest_head[0..status_end], 200),
                );
                try std.testing.expectEqual(
                    refHttpStatusIs(dest_head[0..status_end], 206),
                    proto.httpStatusIs(dest_head[0..status_end], 206),
                );
                try std.testing.expectEqual(
                    refHttpStatusIs(dest_head[0..status_end], 404),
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
                    // A mismatching destination is refused before any byte
                    // moves, whatever the body looks like behind the head.
                    try std.testing.expectError(error.LengthMismatch, dest_call);
                    return;
                }
                _ = dest_call catch |err| switch (err) {
                    error.ReadIncomplete => {
                        // EOF before Content-Length is data loss: refused
                        // outright, never a short success the fill path
                        // would mark filled over hole zeros.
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
            // Independent restatement of relOk's UTF-8 control set
            // (C1 and Default_Ignorable, including VS, tags, soft hyphen).
            if (proto.utf8FormatControlAt(rel, i)) return false;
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

// The request-head harness above mirrors handleConn's pipeline, so parser
// drift shows up as oracle mismatches -- but wiring drift (a reordered
// branch, an uncounted rejection, a reply missing its challenge header)
// would leave both the handler and its mirror agreeing on the wrong thing.
// This harness drives the real handleConn over a socketpair instead and
// pins the published routing contract end to end: auth before method gate,
// method gate before routing, unknown routes 404 ahead of query validation,
// traversal/control paths refused, Range required on /data, and every
// outcome landed in the counter status.json publishes.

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

/// Every outcome handleConn's published order can produce for a head whose
/// origin lookups all miss. `dropped` covers both unroutable shapes: a head
/// that never terminates (EOF before \r\n\r\n) and one whose request line
/// names no target; neither earns a reply, only the malformed counter.
const ServeClass = enum { dropped, unauthorized, method_not_allowed, ping_ok, no_route, bad_path, bad_range, miss };

/// Independent walk of handleConn's decision order over the head the
/// handler will actually see (everything up to and including the blank
/// line; pipelined bytes past it belong to no request).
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
        if (refDigitsU64(length) == null) return .bad_path;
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

/// One connection served end to end against the classifier: the shared
/// body of the fuzz entry below and the mutation drill behind it, kept a
/// plain function of the head so both callers assert identical facts.
fn serveConnCheck(head: []const u8) anyerror!void {
    const want = classifyServedHead(head);

    const gpa = std.testing.allocator;
    // No origin or cache tree sits behind this server: every routed request
    // stops at statOrigin's ENOENT and touches no disk, so a check is a
    // pure function of the input and the only mutable state is the
    // monotonic counters asserted as deltas below.
    var st = store_mod.Store.init(gpa, std.testing.io, "/modelfs-fuzz-absent-origin", "/modelfs-fuzz-absent-cache", 16);
    defer st.deinit();
    var srv = Server{ .gpa = gpa, .io = std.testing.io, .psk = fuzz_request_psk, .store = &st };

    var fds: [2]c_int = undefined;
    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &fds) != 0) return;
    defer sys.close(fds[0]);
    defer sys.close(fds[1]);
    if (sys.writeAll(fds[0], head) < 0) return;
    // End the write half so a non-terminating head meets EOF instead of
    // holding the handler for the full head budget; replies still flow
    // back through this half of the pair.
    _ = c.shutdown(fds[0], c.SHUT_WR);

    // Expected-path warnings (401 source lines, 502 traces) stay off the
    // runner's stderr, like the sibling fault-tolerance tests.
    const prev_log_level = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = prev_log_level;

    const malformed_before = st.stats.http_malformed.load(.monotonic);
    const unauthorized_before = st.stats.http_unauthorized.load(.monotonic);
    // acceptLoop claims one inflight slot per admitted connection; claim
    // the matching slot here so handleConn's unconditional release leaves
    // the gauge level.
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
    // std.testing.fuzz runs each corpus entry once outside the --fuzz
    // runner, so the continuous loop this module's other harnesses rely on
    // never spins here.
    // This drill stands in: mutated corpus shapes get the exact assertions
    // the fuzzer would apply, deterministically, on every ordinary
    // `zig build test` run.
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

// The harnesses above drive handleConn against a deliberately absent origin,
// so every routed request stops at statOrigin's ENOENT and the /data body
// path -- where attacker-chosen Range values meet real file bytes, hydration
// and the streaming loop -- never runs under fuzz. This section pins that
// branch: a tiny fixture origin (one 48-byte model on a 16-byte piece grid,
// one empty file, one directory) sits behind the same socketpair harness,
// and every head is classified by an independent walk of handleConn plus
// serveData's published decisions before the reply bytes are asserted.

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

/// Independent restatement of handleConn's gate order plus serveData's
/// and serveHave's decisions over the fixture. Must stay a pure function
/// of the head: no store state, no clocks. Range on /data is classified
/// before origin kind, so a missing Range on an absent path is 400, not 404.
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
        if (refDigitsU64(length) == null) return .bad_path;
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

/// Bits the server hands out must never carry uninitialized pad bits: the
/// bitmap rides the wire to peers verbatim, so a stray high bit would be a
/// heap-info leak across the trust boundary, not just a wrong answer.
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

/// One connection against the fixture, asserted per classifyDataHead. The
/// cache behind the fixture may already hold pieces from earlier heads in
/// the same run; every assertion below is a function of the origin bytes and
/// geometry only, so state evolution changes nothing the oracle expects --
/// which is what makes the mutated-head drill below safe to sequence.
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
    // Same stand-in for the continuous --fuzz runner as the routing drill
    // above, with one addition the absent-origin harness cannot offer:
    // sequenced heads evolve the cache (fills land, bits persist), and the
    // oracle must hold identically on every iteration anyway.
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

    // The same range must now be refused before the 206 goes on the wire:
    // the peer falls through to another path (then the origin), and this
    // node's serve_verify_fail counter makes the corruption visible.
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

    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    // Warm 3-piece range: hydrateRange + verifyRange (with trusted hashes
    // present) must perform ZERO heap allocations of any size on BOTH srv.gpa
    // and st.gpa, and cache cfd on scratch for streamRange reuse.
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

    // RangeScratch.markFresh anchors on the first hydrated piece and tracks a
    // contiguous run alongside the 64-piece bitmask, so pieces past +63 in a
    // contiguous cold run stay fresh while unhydrated pieces stay false.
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

    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    // Hold file.mu until serveHave enters (taking a ref: refs > 2) and hold it
    // for 25 ms more so serveHave spends real time inside the timed region; a
    // defer-exit timestamp regression would record < 1 ms and fail.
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
        while (!ready.load(.acquire)) sys.sleepMs(std.testing.io, 1);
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
        while (!ready.load(.acquire)) sys.sleepMs(std.testing.io, 1);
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
        // Wait for the worker to return to the idle pool before sending the
        // next sequential request so CI scheduling jitter cannot race
        // `pool_idle += 1` against the next `accept`.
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

    // Distinct batch sizes, including fewer jobs than workers, one job, a
    // full ring, and more jobs than the ring (reused workers): every batch
    // must run each job exactly once. Counted on http_unauthorized: each
    // job is a wrong-PSK /ping, so one run bumps it once, a dropped job
    // leaves it short, a double-run overshoots. A planted ring fault (a
    // worker not advancing pool_head, or the head restoring from a
    // successor batch) either starves a job or replays one, and the count
    // catches it.
    const req = "GET /ping HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n";
    for ([_]usize{ 1, 7, Server.max_inflight, Server.max_inflight - 1, 31 }) |n_jobs| {
        const before = srv.store.stats.http_unauthorized.load(.monotonic);
        var clients: [31]c_int = undefined;
        var addr = loopbackAddr(srv.port());
        for (clients[0..n_jobs]) |*fd| {
            fd.* = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
            try std.testing.expect(fd.* >= 0);
            try std.testing.expectEqual(@as(i32, 0), sys.connectIn(std.testing.io, fd.*, &addr, 5000));
            try std.testing.expect(sys.writeAll(fd.*, req) == @as(isize, @intCast(req.len)));
        }
        defer for (clients[0..n_jobs]) |fd| sys.close(fd);

        // Wait for the batch to fully drain: a job still queued beside a
        // live worker would run during the next batch and smear the count.
        const deadline = sys.monoMs(std.testing.io) +| 10_000;
        var done = false;
        while (sys.monoMs(std.testing.io) < deadline) {
            srv.server.pool_mu.lockUncancelable(std.testing.io);
            const len = srv.server.pool_len;
            srv.server.pool_mu.unlock(std.testing.io);
            const inflight = srv.server.http_inflight.load(.monotonic);
            const cnt = srv.store.stats.http_unauthorized.load(.monotonic);
            if (len == 0 and inflight == 0 and cnt - before == n_jobs) {
                done = true;
                break;
            }
            // A double-run overshoots as soon as it lands; fail at once
            // instead of draining into the surrounding test.
            if (cnt - before > n_jobs) break;
            sys.sleepMs(std.testing.io, 1);
        }
        try std.testing.expect(done);

        // The batch must have used more than one worker: with exactly one
        // worker the test would only prove the serial path, and a pool
        // that silently fell back to one thread would pass it.
        srv.server.pool_mu.lockUncancelable(std.testing.io);
        const spawned = srv.server.pool_spawned;
        srv.server.pool_mu.unlock(std.testing.io);
        if (n_jobs > 1) try std.testing.expect(spawned > 1);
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
                while (!go.load(.acquire)) sys.sleepMs(std.testing.io, 1);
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

    while (!in_data.load(.acquire)) sys.sleepMs(std.testing.io, 1);
    // While filler is blocked inside /data transfer, probe_inflight must
    // already have been released so concurrent readers are not stranded.
    const claim = cat.probeTryClaim("rel.bin");
    if (claim == .claimed) cat.probeRelease("rel.bin");
    release_data.store(true, .release);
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

    var pbuf: [sys.c.PATH_MAX]u8 = undefined;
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

    // Subcase C: concurrent shrink to 20 + valid refill of 4-byte piece 1 with
    // trusted digest -> hydrateRange (already-marked fast path) and verifyRange
    // must BOTH reply 500 against stale file_size=32 without incrementing
    // serve_verify_fail or healing the valid 4-byte piece.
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

/// One request against the fixture server over a socketpair, replied into
/// the caller's buffer; returns the full reply bytes (head + body) as a
/// slice of it.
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
